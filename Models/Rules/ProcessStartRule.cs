using System.Text.RegularExpressions;
using System.Runtime.CompilerServices;
using MLVScan.Abstractions;
using MLVScan.Models;
using MLVScan.Models.Rules.Helpers;
using Mono.Cecil;
using Mono.Cecil.Cil;

namespace MLVScan.Models.Rules
{
    /// <summary>
    /// Detects direct, reflected, emitted, and WMI process launches.
    /// Direct Process.Start calls scale severity based on target, arguments, and supporting behavior.
    ///
    /// Severity levels:
    /// - Critical: Staged loader execution chain (download -> temp drop -> execute), or LOLBin with suspicious/evasive args
    /// - High: LOLBin execution without suspicious arguments, or suspicious arguments with unknown target
    /// - Medium: Unknown external process with arguments
    /// - Low: Known safe external tool (yt-dlp, ffmpeg, etc.)
    ///
    /// Suppresses safe patterns like:
    /// - Bare "explorer.exe" calls (Windows Explorer file/folder operations)
    /// - Current process restart patterns
    /// </summary>
    public class ProcessStartRule : IScanRule
    {
        private const long MaxRestartReachabilityWork = 4_000_000;

        private static readonly ConditionalWeakTable<
            Mono.Collections.Generic.Collection<Instruction>, RestartAnalysisComplexity>
            RestartAnalysisComplexities = new();

        private static readonly ConditionalWeakTable<
            Mono.Collections.Generic.Collection<Instruction>, RestartAnalysisComplexity>
            ExplorerAnalysisComplexities = new();

        private Severity _severity = Severity.Critical;
        private readonly ValueResolutionLimits _resolutionLimits;

        public ProcessStartRule() : this(new ScanConfig()) { }

        internal ProcessStartRule(ScanConfig config) => _resolutionLimits = new ValueResolutionLimits(config);

        internal const string ResolutionBudgetRuleId = "ValueResolutionBudget";


        public string Description => "Detected Process.Start call which could execute arbitrary programs.";
        public Severity Severity => _severity;
        public string RuleId => "ProcessStartRule";
        public bool RequiresCompanionFinding => false;

        public IDeveloperGuidance? DeveloperGuidance => new DeveloperGuidance(
            "Process launches can legitimately open folders, invoke tools, or restart an application. Review the target, arguments, " +
            "script contents, and blocking recommendation together. A finding alone does not require a code change. " +
            "If it preserves the required behavior, a direct launch with explicit arguments is easier to analyze than an encoded shell script. " +
            "A direct executable restart is not a drop-in replacement for a launcher URI or a helper that must wait for shutdown. " +
            "Report reproducible false positives with the schema report and relevant launch code.",
            "https://learn.microsoft.com/dotnet/api/system.diagnostics.processstartinfo",
            new[]
            {
                "ProcessStartInfo { FileName = trustedExecutable, UseShellExecute = false } - direct executable launch",
                "ProcessStartInfo.ArgumentList - separate arguments where supported by the target runtime",
                "ProcessStartInfo { FileName = validatedFolderOrUri, UseShellExecute = true } - OS association when intended",
                "Environment.ProcessPath (where supported), or Process.GetCurrentProcess().MainModule?.FileName - resolve the current executable; validate before launch"
            },
            isRemediable: true
        );

        private static readonly HashSet<string> LolBinExecutables = new(StringComparer.OrdinalIgnoreCase)
        {
            "powershell.exe",
            "powershell",
            "pwsh.exe",
            "pwsh",
            "cmd.exe",
            "cmd",
            "mshta.exe",
            "mshta",
            "wscript.exe",
            "wscript",
            "cscript.exe",
            "cscript",
            "regsvr32.exe",
            "regsvr32",
            "rundll32.exe",
            "rundll32",
            "certutil.exe",
            "certutil",
            "bitsadmin.exe",
            "bitsadmin",
            "msiexec.exe",
            "msiexec",
            "svchost.exe",
            "svchost",
            "sc.exe",
            "sc",
            "schtasks.exe",
            "schtasks",
            "wmic.exe",
            "wmic"
        };

        private static readonly HashSet<string> KnownSafeTools = new(StringComparer.OrdinalIgnoreCase)
        {
            "yt-dlp.exe",
            "yt-dlp",
            "ffmpeg.exe",
            "ffmpeg",
            "ffprobe.exe",
            "ffprobe",
            "git.exe",
            "git",
            "node.exe",
            "node",
            "npm.exe",
            "npm",
            "python.exe",
            "python",
            "dotnet.exe",
            "dotnet"
        };

        private static readonly HashSet<string> DownloaderExecutables = new(StringComparer.OrdinalIgnoreCase)
        {
            "curl.exe",
            "curl",
            "wget.exe",
            "wget"
        };

        private static readonly Regex SuspiciousArgumentPattern = new Regex(
            @"(?i)((-|/)ep\s+bypass|(-|/)executionpolicy\s+bypass|(-|/)enc(odedcommand)?\s+[A-Za-z0-9+/=]|(-|/)nop(rofile)?\b|iex|invoke-(expression|webrequest|restmethod)|iwr\s+|irm\s+|\biwx\b|\biwe\b|downloadstring|downloadfile|start-bitstransfer|hidden|windowstyle\s+hidden|(-|/)w\s+hidden|createnowindow|net\.webclient|system\.net\.webclient|\b(?:curl|wget)\b|out-file|set-content|add-content|>\s*[\w\\]|out-string|base64|frombase64string)",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static readonly Regex ResolverPlaceholderPattern = new Regex(
            @"<(?:arg\s+\d+|local\s+[^>]*|field\s+[^>]*|static-field\s+[^>]*|dynamic[^>]*|unknown[^>]*|null|boxed-value)>",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static readonly Regex TempPathPattern = new Regex(
            @"(?i)(%temp%|%tmp%|\\temp\\|\\tmp\\|gettemppath|gettempfile)",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static readonly Regex DownloadPattern = new Regex(
            @"https?://[^\s""'<>]+",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static readonly Regex ScriptDropExtensionPattern = new Regex(
            @"(?i)\.(bat|cmd|ps1|psm1|psd1|vbs|vbe|js|jse|wsf|wsh|hta|sct)(\b|\s|\""|'|$)",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static readonly Regex ExecutableShellTargetPattern = new Regex(
            @"(?i)\.(exe|com|pif|msi|msp|mst|scr|cpl|lnk|url|scf|application|appref-ms|gadget|diagcab|chm|jar|reg|inf|settingcontent-ms)(\b|\s|\""|'|$)",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static readonly Regex StagedLoaderPivotPattern = new Regex(
            @"(?i)(\s/c\s|\s/k\s|start-process|\bstart\b|\bcall\b|&&|\|)",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static readonly Regex StagedLoaderDownloadCommandPattern = new Regex(
            @"(?i)(\biwr\b|invoke-webrequest|\birm\b|invoke-restmethod|\biex\b|invoke-expression|\biwx\b|\biwe\b|downloadstring|downloadfile|start-bitstransfer|new-object\s+net\.webclient|\bcurl\b|\bwget\b)",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static readonly HashSet<string> SystemAssemblies = new(StringComparer.OrdinalIgnoreCase)
        {
            "mscorlib",
            "System",
            "System.Core",
            "netstandard",
            "System.Runtime",
            "System.Diagnostics.Process"
        };

        private static bool IsSystemAssembly(string assemblyName)
        {
            if (string.IsNullOrEmpty(assemblyName))
                return false;

            // Exact match for common system assemblies
            if (SystemAssemblies.Contains(assemblyName))
                return true;

            // Check for common system assembly prefixes
            if (assemblyName.StartsWith("System.", StringComparison.OrdinalIgnoreCase) ||
                assemblyName.StartsWith("Microsoft.", StringComparison.OrdinalIgnoreCase))
                return true;

            // Check for version-qualified assemblies (e.g., System.Diagnostics.Process.dll)
            if (assemblyName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
            {
                var baseName = assemblyName.Substring(0, assemblyName.Length - 4);
                if (SystemAssemblies.Contains(baseName))
                    return true;
            }

            return false;
        }

        public bool IsSuspicious(MethodReference method)
        {
            if (method?.DeclaringType == null)
                return false;

            var typeName = method.DeclaringType.FullName;
            var methodName = method.Name;

            return (typeName.Contains("System.Diagnostics.Process") && methodName == "Start") ||
                   (typeName.Contains("Process") && methodName == "Start");
        }

        /// <inheritdoc />
        public IEnumerable<ScanFinding> AnalyzeInstructions(MethodDefinition method,
            Mono.Collections.Generic.Collection<Instruction> instructions, MethodSignals methodSignals)
        {
            for (int index = 0; index < instructions.Count; index++)
            {
                if (instructions[index].Operand is not MethodReference called ||
                    instructions[index].OpCode.Code is not (Code.Call or Code.Callvirt))
                {
                    continue;
                }

                bool invoke = ObfuscatedSinkMatcher.IsReflectionInvokeSink(called.DeclaringType.FullName, called.Name);
                if (called.DeclaringType.FullName == "System.Diagnostics.Process" && called.Name == "Start" &&
                    RestartScriptAnalyzer.IsConstrainedRestart(method, index))
                {
                    yield return new ScanFinding($"{method.DeclaringType.FullName}.{method.Name}:{instructions[index].Offset}",
                        "Constrained restart script: waits for the current process and launches a fixed Steam app URI. " +
                        "The written script and encoded launcher are bound; optional operations are limited to logging and pending-delete cleanup.",
                        Severity.Low)
                    {
                        RuleId = RuleId,
                        HasConstrainedRestartEvidence = true,
                        SourceInstruction = InstructionIdentity.For(instructions[index])
                    };
                }

                bool emit = called.DeclaringType.FullName == "System.Reflection.Emit.ILGenerator" && called.Name == "Emit" &&
                            called.Parameters.Count == 2 && called.Parameters[1].ParameterType.FullName == "System.Reflection.MethodInfo";
                bool reflectedStart = (invoke || emit) && ExecutionTargetMatcher.IsReflectedProcessStart(method, index, emit);
                bool wmiCreate = called.DeclaringType.FullName is "System.Management.ManagementClass" or "System.Management.ManagementObject" &&
                                 called.Name == "InvokeMethod" &&
                                 InstructionValueResolver.TryResolveCallArgumentDisplay(method, called, instructions, index, 0, out string member) &&
                                 member == "Create" && IsWmiProcessReceiver(method, index);
                if (reflectedStart || wmiCreate)
                {
                    yield return new ScanFinding($"{method.DeclaringType.FullName}.{method.Name}:{instructions[index].Offset}",
                        wmiCreate ? "Detected WMI Win32_Process.Create execution." :
                        emit ? "Detected Process.Start emitted into runtime-generated IL." : "Detected Process.Start execution through reflection.",
                        Severity.High, called.FullName)
                    {
                        RuleId = RuleId,
                        RiskScore = 85,
                        BypassCompanionCheck = true
                    };
                }
            }
        }

        private static bool IsWmiProcessReceiver(MethodDefinition method, int callIndex)
        {
            var instructions = method.Body.Instructions;
            if (!InstructionValueResolver.TryResolveCallReceiverIdentity(instructions, callIndex,
                    method.Body.ExceptionHandlers.ToArray(), out string receiver) ||
                !receiver.StartsWith("new:", StringComparison.Ordinal) ||
                !int.TryParse(receiver[4..], out int constructorIndex) ||
                instructions[constructorIndex].Operand is not MethodReference constructor ||
                constructor.DeclaringType.FullName is not ("System.Management.ManagementClass" or "System.Management.ManagementObject"))
            {
                return false;
            }

            return constructor.Parameters.Select((_, argument) => argument).Any(argument =>
                InstructionValueResolver.TryResolveCallArgumentDisplay(method, constructor, instructions, constructorIndex,
                    argument, out string className) && className.Equals("Win32_Process", StringComparison.OrdinalIgnoreCase));
        }

        public IEnumerable<ScanFinding> AnalyzeContextualPattern(
            MethodReference method,
            Mono.Collections.Generic.Collection<Instruction> instructions,
            int instructionIndex,
            MethodSignals methodSignals)
        {
            if (method?.DeclaringType == null)
                yield break;

            if (!IsSuspicious(method))
                yield break;

            // Skip findings at the framework/BCL method level - we only want findings at the caller level
            // This prevents duplicate findings like:
            // - System.Diagnostics.Process.Start:285 (less useful - framework method)
            // - MoreTrees.Mod/<AsyncSwitch>d__1.MoveNext:285 (useful - actual malicious code)
            //
            // IMPORTANT: Check by assembly name, not namespace, to prevent bypass attacks
            // where attacker creates their own "System.Diagnostics" namespace
            var declaringType = method.DeclaringType;
            if (declaringType?.Scope != null)
            {
                var assemblyName = declaringType.Scope.Name;
                // Only skip if it's from a real BCL/system assembly
                if (IsSystemAssembly(assemblyName))
                {
                    yield break;
                }
            }

            var target = ExtractProcessTarget(null, method, instructions, instructionIndex);
            var arguments = ExtractProcessArguments(null, method, instructions, instructionIndex);

            // Detect ProcessStartInfo evasion indicators
            var hasUseShell =
                InstructionValueResolver.TryResolveUseShellExecute(null, instructions, instructionIndex,
                    out var useShell);
            var hasCreateNoWin =
                InstructionValueResolver.TryResolveCreateNoWindow(null, instructions, instructionIndex,
                    out var createNoWin);
            var hasWindowStyle =
                InstructionValueResolver.TryResolveWindowStyle(null, instructions, instructionIndex,
                    out var windowStyle);
            var hasWorkingDir =
                InstructionValueResolver.TryResolveWorkingDirectory(null, instructions, instructionIndex,
                    out var workingDir);

            var useShellExecute = hasUseShell && useShell == true;
            var createNoWindow = hasCreateNoWin && createNoWin == true;
            var windowStyleHidden = hasWindowStyle && windowStyle == 1; // 1 = Hidden
            var workingDirectoryIsTemp = hasWorkingDir && workingDir != null && TempPathPattern.IsMatch(workingDir);
            var hasUseShellExecuteIndicator = hasUseShell || HasProcessStartInfoSetter(instructions, instructionIndex, "set_UseShellExecute");
            var hasCreateNoWindowIndicator = hasCreateNoWin || HasProcessStartInfoSetter(instructions, instructionIndex, "set_CreateNoWindow");
            var hasWindowStyleIndicator = hasWindowStyle || HasProcessStartInfoSetter(instructions, instructionIndex, "set_WindowStyle");
            var hasWorkingDirectoryIndicator = hasWorkingDir || HasProcessStartInfoSetter(instructions, instructionIndex, "set_WorkingDirectory");
            var hasRedirectStandardInputIndicator =
                HasProcessStartInfoSetter(instructions, instructionIndex, "set_RedirectStandardInput");
            var hasRedirectStandardOutputIndicator =
                HasProcessStartInfoSetter(instructions, instructionIndex, "set_RedirectStandardOutput");
            var hasRedirectStandardErrorIndicator =
                HasProcessStartInfoSetter(instructions, instructionIndex, "set_RedirectStandardError");

            // Static string overloads do not consume a ProcessStartInfo. Setters on another
            // object earlier in the method cannot describe this launch (including catch fallbacks).
            if (!method.HasThis && !method.Parameters.Any(p =>
                    p.ParameterType.FullName == "System.Diagnostics.ProcessStartInfo"))
            {
                useShellExecute = createNoWindow = windowStyleHidden = workingDirectoryIsTemp = false;
                hasUseShellExecuteIndicator = hasCreateNoWindowIndicator = hasWindowStyleIndicator = false;
                hasWorkingDirectoryIndicator = hasRedirectStandardInputIndicator = false;
                hasRedirectStandardOutputIndicator = hasRedirectStandardErrorIndicator = false;
            }

            var targetLower = target.ToLowerInvariant().Trim('"');
            var argumentsLower = arguments.ToLowerInvariant();

            var (severity, riskReason) = DetermineSeverity(targetLower, argumentsLower, target, arguments,
                useShellExecute, createNoWindow, windowStyleHidden, workingDirectoryIsTemp,
                hasUseShellExecuteIndicator, hasCreateNoWindowIndicator, hasWindowStyleIndicator,
                hasWorkingDirectoryIndicator, hasRedirectStandardInputIndicator,
                hasRedirectStandardOutputIndicator, hasRedirectStandardErrorIndicator,
                methodSignals?.HasNetworkCall == true,
                methodSignals?.HasFileWrite == true);

            if (severity == null)
                yield break;

            var description =
                $"Detected Process.Start call which could execute arbitrary programs. Target: {target}. Arguments: {arguments}";

            // Add evasion indicators to description
            var evasionIndicators = new List<string>();
            AddProcessStartInfoIndicators(evasionIndicators, useShellExecute, createNoWindow, windowStyleHidden,
                workingDirectoryIsTemp, hasUseShellExecuteIndicator, hasCreateNoWindowIndicator,
                hasWindowStyleIndicator, hasWorkingDirectoryIndicator);

            if (evasionIndicators.Count > 0)
            {
                description += " [Evasion: " + string.Join(", ", evasionIndicators) + "]";
            }

            if (!string.IsNullOrEmpty(riskReason))
                description += $" [{riskReason}]";

            var attributes = CreateFindingAttributes(target, arguments, evasionIndicators, riskReason);

            var snippetBuilder = new System.Text.StringBuilder();
            int contextLines = 2;
            for (int j = Math.Max(0, instructionIndex - contextLines);
                 j < Math.Min(instructions.Count, instructionIndex + contextLines + 1);
                 j++)
            {
                snippetBuilder.Append(j == instructionIndex ? ">>> " : "    ");
                snippetBuilder.AppendLine(instructions[j].ToString());
            }

            yield return new ScanFinding(
                $"{method.DeclaringType.FullName}.{method.Name}:{instructions[instructionIndex].Offset}",
                description,
                severity.Value,
                snippetBuilder.ToString().TrimEnd())
            {
                Attributes = attributes
            };
        }

        private static bool ContainsPossibleExecutable(string target, IEnumerable<string> executables) =>
            target.Contains("<ambiguous", StringComparison.Ordinal) && executables.Any(executable =>
                Regex.IsMatch(target, @"(?<![a-z0-9_.-])" + Regex.Escape(executable) + @"(?![a-z0-9_.-])",
                    RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100)));

        private (Severity? severity, string? reason) DetermineSeverity(
            string targetLower,
            string argumentsLower,
            string targetDisplay,
            string argumentsDisplay,
            bool useShellExecute = false,
            bool createNoWindow = false,
            bool windowStyleHidden = false,
            bool workingDirectoryIsTemp = false,
            bool hasUseShellExecuteIndicator = false,
            bool hasCreateNoWindowIndicator = false,
            bool hasWindowStyleIndicator = false,
            bool hasWorkingDirectoryIndicator = false,
            bool hasRedirectStandardInputIndicator = false,
            bool hasRedirectStandardOutputIndicator = false,
            bool hasRedirectStandardErrorIndicator = false,
            bool hasNetworkCallSignal = false,
            bool hasFileWriteSignal = false)
        {
            bool isLolBin = LolBinExecutables.Contains(targetLower) ||
                            ContainsPossibleExecutable(targetLower, LolBinExecutables) ||
                            LolBinExecutables.Any(lol =>
                                targetLower.EndsWith("\\" + lol) || targetLower.EndsWith("/" + lol));

            bool isKnownSafe = KnownSafeTools.Contains(targetLower) ||
                               KnownSafeTools.Any(safe =>
                                   targetLower.EndsWith("\\" + safe) || targetLower.EndsWith("/" + safe));

            bool isDownloader = DownloaderExecutables.Contains(targetLower) ||
                                ContainsPossibleExecutable(targetLower, DownloaderExecutables) ||
                                DownloaderExecutables.Any(downloader =>
                                    targetLower.EndsWith("\\" + downloader) ||
                                    targetLower.EndsWith("/" + downloader));

            var literalArguments = ResolverPlaceholderPattern.Replace(argumentsLower, " ");
            bool hasLiteralArguments = !string.IsNullOrWhiteSpace(literalArguments) &&
                                       argumentsLower != "<unknown/no-arguments>";
            bool hasSuspiciousArgs = hasLiteralArguments &&
                                     SuspiciousArgumentPattern.IsMatch(literalArguments);

            bool hasDownloadUrl = hasLiteralArguments &&
                                  DownloadPattern.IsMatch(literalArguments);

            bool hasTempPath = hasLiteralArguments &&
                               TempPathPattern.IsMatch(literalArguments);

            bool hasScriptDropExtension = hasLiteralArguments &&
                                          ScriptDropExtensionPattern.IsMatch(literalArguments);

            bool hasStagedLoaderPivot = hasLiteralArguments &&
                                        StagedLoaderPivotPattern.IsMatch(literalArguments);

            bool hasStagedDownloadCommand = hasLiteralArguments &&
                                            StagedLoaderDownloadCommandPattern.IsMatch(literalArguments);

            bool isUnknownTarget = targetLower.Contains("<unknown") || targetLower.Contains("<dynamic") ||
                                   targetLower.Contains("<ambiguous") || targetLower.Contains("<field") || targetLower.Contains("<static-field");

            // Check for evasion indicators first - these escalate severity
            bool hasStrongEvasionIndicators =
                useShellExecute || createNoWindow || windowStyleHidden || workingDirectoryIsTemp;

            bool hasProcessStartInfoIndicators =
                hasUseShellExecuteIndicator || hasCreateNoWindowIndicator || hasWindowStyleIndicator ||
                hasWorkingDirectoryIndicator;

            bool hasEvasionIndicators = hasStrongEvasionIndicators || hasProcessStartInfoIndicators;
            bool hasRedirectedStandardIo =
                hasRedirectStandardInputIndicator || hasRedirectStandardOutputIndicator ||
                hasRedirectStandardErrorIndicator;
            bool isControlledChildProcess =
                !isLolBin &&
                !hasSuspiciousArgs &&
                !hasDownloadUrl &&
                !hasTempPath &&
                !hasScriptDropExtension &&
                !hasStagedDownloadCommand &&
                !hasStagedLoaderPivot &&
                !hasNetworkCallSignal &&
                !hasFileWriteSignal &&
                !useShellExecute &&
                createNoWindow &&
                hasRedirectedStandardIo;

            bool hasStagedLoaderChain =
                hasDownloadUrl &&
                (hasTempPath || hasScriptDropExtension || workingDirectoryIsTemp) &&
                (hasStagedDownloadCommand || hasStagedLoaderPivot || hasSuspiciousArgs || hasFileWriteSignal ||
                 hasNetworkCallSignal);

            if (hasStagedLoaderChain)
            {
                if (isLolBin || hasStrongEvasionIndicators || hasFileWriteSignal || hasNetworkCallSignal)
                {
                    return (Severity.Critical, "Staged loader chain (download -> temp drop -> execute)");
                }

                if (hasProcessStartInfoIndicators)
                {
                    return (Severity.Critical,
                        "Staged loader chain with ProcessStartInfo execution indicators");
                }

                return (Severity.High, "Potential staged loader chain (download -> temp drop -> execute)");
            }

            if (isDownloader && hasDownloadUrl)
            {
                return (Severity.Critical, "Downloader executable with URL arguments");
            }

            if (isKnownSafe)
            {
                if ((hasDownloadUrl && hasTempPath && hasEvasionIndicators) ||
                    (hasEvasionIndicators && hasFileWriteSignal && hasNetworkCallSignal))
                {
                    return (Severity.High, "Known tool with suspicious download-and-execute chain");
                }

                if (hasSuspiciousArgs && hasEvasionIndicators)
                {
                    return (Severity.High, "Known tool with suspicious hidden execution arguments");
                }

                if (hasEvasionIndicators || hasSuspiciousArgs || hasDownloadUrl || hasTempPath)
                {
                    return (Severity.Medium, "Known external tool with elevated execution context");
                }

                return (Severity.Low, "Known external tool");
            }

            if (isControlledChildProcess)
            {
                return (Severity.Medium, "Controlled child process with redirected I/O");
            }

            // A hidden, redirected cmd helper with unresolved arguments is a primitive signal.
            // Keep it visible for correlation without equating missing command evidence with a proven payload.
            bool isCommandShell = targetLower is "cmd" or "cmd.exe" ||
                                  targetLower.EndsWith("/cmd.exe", StringComparison.Ordinal) ||
                                  targetLower.EndsWith("\\cmd.exe", StringComparison.Ordinal);
            if (isCommandShell && createNoWindow && !useShellExecute && !windowStyleHidden && !workingDirectoryIsTemp &&
                hasRedirectStandardOutputIndicator && hasRedirectStandardErrorIndicator &&
                ResolverPlaceholderPattern.IsMatch(argumentsLower) && !hasSuspiciousArgs && !hasDownloadUrl &&
                !hasTempPath && !hasScriptDropExtension && !hasStagedDownloadCommand &&
                !hasNetworkCallSignal && !hasFileWriteSignal)
            {
                return (Severity.High, "Shell helper with unresolved arguments and redirected I/O");
            }

            if (hasStrongEvasionIndicators && isLolBin)
            {
                var reasons = new List<string>();
                if (useShellExecute)
                    reasons.Add("UseShellExecute");
                if (createNoWindow)
                    reasons.Add("CreateNoWindow");
                if (windowStyleHidden)
                    reasons.Add("WindowStyle.Hidden");
                if (workingDirectoryIsTemp)
                    reasons.Add("WorkingDirectory=Temp");
                return (Severity.Critical, $"LOLBin with hidden execution ({string.Join(", ", reasons)})");
            }

            if (hasProcessStartInfoIndicators && isLolBin)
            {
                return (Severity.Critical, "LOLBin with ProcessStartInfo execution indicators");
            }

            if (hasStrongEvasionIndicators && hasSuspiciousArgs)
            {
                return (Severity.Critical, "Process with evasion and suspicious arguments");
            }

            if (hasProcessStartInfoIndicators && hasSuspiciousArgs)
            {
                return (Severity.Critical, "ProcessStartInfo execution with suspicious arguments");
            }

            if (hasStrongEvasionIndicators && hasDownloadUrl)
            {
                return (Severity.Critical, "Process with evasion and download URL");
            }

            if (hasProcessStartInfoIndicators && hasDownloadUrl)
            {
                return (Severity.Critical, "ProcessStartInfo execution with download URL");
            }

            if (hasStrongEvasionIndicators && hasTempPath)
            {
                return (Severity.Critical, "Process with evasion and temp path execution");
            }

            if (hasProcessStartInfoIndicators && hasTempPath)
            {
                return (Severity.Critical, "ProcessStartInfo execution with temp path indicator");
            }

            if (hasStrongEvasionIndicators)
            {
                var reasons = new List<string>();
                if (useShellExecute)
                    reasons.Add("UseShellExecute");
                if (createNoWindow)
                    reasons.Add("CreateNoWindow");
                if (windowStyleHidden)
                    reasons.Add("WindowStyle.Hidden");
                if (workingDirectoryIsTemp)
                    reasons.Add("WorkingDirectory=Temp");
                return (Severity.High, $"Hidden process execution ({string.Join(", ", reasons)})");
            }

            if (hasProcessStartInfoIndicators)
            {
                var reasons = new List<string>();
                if (hasUseShellExecuteIndicator)
                    reasons.Add("UseShellExecute");
                if (hasCreateNoWindowIndicator)
                    reasons.Add("CreateNoWindow");
                if (hasWindowStyleIndicator)
                    reasons.Add("WindowStyle");
                if (hasWorkingDirectoryIndicator)
                    reasons.Add("WorkingDirectory");
                return (Severity.High,
                    $"ProcessStartInfo execution indicators ({string.Join(", ", reasons)})");
            }

            if (isLolBin && hasSuspiciousArgs)
            {
                return (Severity.Critical, "LOLBin with suspicious arguments");
            }

            if (isLolBin && hasDownloadUrl)
            {
                return (Severity.Critical, "LOLBin with URL in arguments");
            }

            if (isLolBin && hasTempPath)
            {
                return (Severity.Critical, "LOLBin with temp path execution");
            }

            if (isLolBin)
            {
                return (Severity.High, "LOLBin execution");
            }

            if (hasSuspiciousArgs && hasDownloadUrl)
            {
                if (hasEvasionIndicators && hasTempPath)
                {
                    return (Severity.Critical, "Process with hidden suspicious download-to-temp execution");
                }

                return (Severity.High, "Process with suspicious download arguments");
            }

            if (hasSuspiciousArgs)
            {
                return (Severity.High, "Process with suspicious arguments");
            }

            if (isUnknownTarget && !string.IsNullOrEmpty(argumentsLower) && argumentsLower != "<unknown/no-arguments>")
            {
                return (Severity.Medium, "Unknown target with arguments");
            }

            if (isKnownSafe)
            {
                return (Severity.Low, "Known external tool");
            }

            if (isUnknownTarget)
            {
                return (Severity.Medium, "Unknown process target");
            }

            return (Severity.Medium, "External process execution");
        }

        public string GetFindingDescription(
            MethodReference method,
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int instructionIndex)
        {
            return BuildFindingDescription(null, method, instructions, instructionIndex, out _);
        }

        public string GetFindingDescription(
            MethodDefinition containingMethod,
            MethodReference method,
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int instructionIndex)
        {
            return BuildFindingDescription(containingMethod, method, instructions, instructionIndex, out _);
        }

        internal string BuildFindingDescription(
            MethodDefinition? containingMethod,
            MethodReference method,
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int instructionIndex, out bool resolutionBudgetExceeded)
        {
            return BuildFindingDescription(containingMethod, method, instructions, instructionIndex,
                out resolutionBudgetExceeded, out _);
        }

        internal string BuildFindingDescription(
            MethodDefinition? containingMethod,
            MethodReference method,
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int instructionIndex, out bool resolutionBudgetExceeded, out FindingAttributes attributes)
        {
            var exceeded = false;
            Action reportLimit = () => exceeded = true;
            string target = ExtractProcessTarget(containingMethod, method, instructions, instructionIndex, reportLimit);
            string arguments = ExtractProcessArguments(containingMethod, method, instructions, instructionIndex, reportLimit);

            // Detect ProcessStartInfo evasion indicators
            var hasUseShell = InstructionValueResolver.TryResolveUseShellExecute(containingMethod, instructions,
                instructionIndex, out var useShell);
            var hasCreateNoWin = InstructionValueResolver.TryResolveCreateNoWindow(containingMethod, instructions,
                instructionIndex, out var createNoWin);
            var hasWindowStyle = InstructionValueResolver.TryResolveWindowStyle(containingMethod, instructions,
                instructionIndex, out var windowStyle);
            var hasWorkingDir = InstructionValueResolver.TryResolveWorkingDirectory(containingMethod, instructions,
                instructionIndex, out var workingDir);

            var useShellExecute = hasUseShell && useShell == true;
            var createNoWindow = hasCreateNoWin && createNoWin == true;
            var windowStyleHidden = hasWindowStyle && windowStyle == 1; // 1 = Hidden
            var workingDirectoryIsTemp = hasWorkingDir && workingDir != null && TempPathPattern.IsMatch(workingDir);
            var hasUseShellExecuteIndicator = hasUseShell || HasProcessStartInfoSetter(instructions, instructionIndex, "set_UseShellExecute");
            var hasCreateNoWindowIndicator = hasCreateNoWin || HasProcessStartInfoSetter(instructions, instructionIndex, "set_CreateNoWindow");
            var hasWindowStyleIndicator = hasWindowStyle || HasProcessStartInfoSetter(instructions, instructionIndex, "set_WindowStyle");
            var hasWorkingDirectoryIndicator = hasWorkingDir || HasProcessStartInfoSetter(instructions, instructionIndex, "set_WorkingDirectory");
            var hasRedirectStandardInputIndicator =
                HasProcessStartInfoSetter(instructions, instructionIndex, "set_RedirectStandardInput");
            var hasRedirectStandardOutputIndicator =
                HasProcessStartInfoSetter(instructions, instructionIndex, "set_RedirectStandardOutput");
            var hasRedirectStandardErrorIndicator =
                HasProcessStartInfoSetter(instructions, instructionIndex, "set_RedirectStandardError");

            var description = $"{Description} Target: {target}. Arguments: {arguments}";

            // Static string overloads do not consume a ProcessStartInfo. Setters on another
            // object earlier in the method cannot describe this launch (including catch fallbacks).
            if (!method.HasThis && !method.Parameters.Any(p =>
                    p.ParameterType.FullName == "System.Diagnostics.ProcessStartInfo"))
            {
                useShellExecute = createNoWindow = windowStyleHidden = workingDirectoryIsTemp = false;
                hasUseShellExecuteIndicator = hasCreateNoWindowIndicator = hasWindowStyleIndicator = false;
                hasWorkingDirectoryIndicator = hasRedirectStandardInputIndicator = false;
                hasRedirectStandardOutputIndicator = hasRedirectStandardErrorIndicator = false;
            }

            var targetLower = target.ToLowerInvariant().Trim('"');
            var argumentsLower = arguments.ToLowerInvariant();

            var (severity, riskReason) = DetermineSeverity(targetLower, argumentsLower, target, arguments,
                useShellExecute, createNoWindow, windowStyleHidden, workingDirectoryIsTemp,
                hasUseShellExecuteIndicator, hasCreateNoWindowIndicator, hasWindowStyleIndicator,
                hasWorkingDirectoryIndicator, hasRedirectStandardInputIndicator,
                hasRedirectStandardOutputIndicator, hasRedirectStandardErrorIndicator);

            _severity = severity ?? Severity.Medium;

            // Add evasion indicators to description
            var evasionIndicators = new List<string>();
            AddProcessStartInfoIndicators(evasionIndicators, useShellExecute, createNoWindow, windowStyleHidden,
                workingDirectoryIsTemp, hasUseShellExecuteIndicator, hasCreateNoWindowIndicator,
                hasWindowStyleIndicator, hasWorkingDirectoryIndicator);

            if (evasionIndicators.Count > 0)
            {
                description += " [Evasion: " + string.Join(", ", evasionIndicators) + "]";
            }

            if (!string.IsNullOrEmpty(riskReason))
            {
                description += $" [{riskReason}]";
            }

            attributes = CreateFindingAttributes(target, arguments, evasionIndicators, riskReason);
            resolutionBudgetExceeded = exceeded;
            return description;
        }

        public bool ShouldSuppressFinding(
            MethodReference method,
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int instructionIndex,
            MethodSignals methodSignals,
            MethodSignals? typeSignals = null)
        {
            if (methodSignals?.HasEnvironmentVariableModification == true ||
                typeSignals?.HasEnvironmentVariableModification == true)
            {
                return false;
            }

            if (methodSignals?.HasFileWrite == true ||
                typeSignals?.HasFileWrite == true)
            {
                return false;
            }

            var exceptionHandlers = methodSignals?.ExceptionHandlers ?? Array.Empty<ExceptionHandler>();

            if (IsSafeBareExplorerLaunch(method, instructions, instructionIndex, exceptionHandlers))
            {
                return true;
            }

            if (IsSafeShellFolderLaunch(method, instructions, instructionIndex, exceptionHandlers))
            {
                return true;
            }

            if (IsCurrentProcessRestart(method, instructions, instructionIndex,
                    exceptionHandlers))
            {
                return true;
            }

            return false;
        }

        private static bool IsSafeBareExplorerLaunch(
            MethodReference processStartMethod,
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int processStartIndex,
            IReadOnlyList<ExceptionHandler> exceptionHandlers)
        {
            if (processStartMethod == null ||
                !IsExplorerAnalysisWithinBudget(instructions) ||
                processStartMethod.Parameters.Count is < 1 or > 2 ||
                !InstructionValueResolver.TryResolveCallArgumentDisplay(null, processStartMethod, instructions,
                    processStartIndex, 0, exceptionHandlers, out var target) ||
                !InstructionValueResolver.TryResolveCallArgumentProducerIndex(processStartMethod, instructions,
                    processStartIndex, 0, exceptionHandlers, out var targetProducerIndex) ||
                !InstructionValueResolver.TryResolveCallArgumentIdentity(processStartMethod, instructions,
                    processStartIndex, 0, exceptionHandlers, out _) ||
                !target.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (HasPathManipulation(instructions, targetProducerIndex, processStartIndex))
                return false;

            if (processStartMethod.Parameters.Count == 1)
                return true;

            if (!InstructionValueResolver.TryResolveCallArgumentIdentity(processStartMethod, instructions,
                    processStartIndex, 1, exceptionHandlers, out var launchArgumentIdentity))
            {
                return false;
            }

            bool hasDisplay = InstructionValueResolver.TryResolveCallArgumentDisplay(null, processStartMethod,
                instructions, processStartIndex, 1, exceptionHandlers, out var launchArgument);
            if (hasDisplay &&
                (ScriptDropExtensionPattern.IsMatch(launchArgument) ||
                 ExecutableShellTargetPattern.IsMatch(launchArgument)))
            {
                return false;
            }

            return (hasDisplay && !IsUnsafeShellTarget(launchArgument)) ||
                   IsValidatedExplorerFolderArgument(launchArgumentIdentity, instructions,
                       processStartIndex, exceptionHandlers);
        }

        private static bool IsValidatedExplorerFolderArgument(
            string launchArgumentIdentity,
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int processStartIndex,
            IReadOnlyList<ExceptionHandler> exceptionHandlers)
        {
            int searchStart = Math.Max(0, processStartIndex - 80);
            for (int i = searchStart; i < processStartIndex; i++)
            {
                if (instructions[i].Operand is not MethodReference directoryMethod ||
                    directoryMethod.DeclaringType?.FullName != "System.IO.Directory" ||
                    directoryMethod.Name is not ("Exists" or "CreateDirectory") ||
                    !InstructionValueResolver.TryResolveCallArgumentIdentity(directoryMethod, instructions, i, 0,
                        exceptionHandlers, out var directoryIdentity) ||
                    !directoryIdentity.Equals(launchArgumentIdentity, StringComparison.Ordinal) ||
                    !InstructionValueResolver.IsGuaranteedToExecuteBefore(
                        instructions, exceptionHandlers, i, processStartIndex))
                {
                    continue;
                }

                if (directoryMethod.Name == "CreateDirectory" ||
                    IsTrueDirectoryExistsGuard(instructions, i, processStartIndex) ||
                    IsEnsureDirectoryGuard(instructions, i, processStartIndex, launchArgumentIdentity,
                        exceptionHandlers))
                {
                    return true;
                }
            }

            return false;
        }

        internal static bool IsExplorerAnalysisWithinBudget(
            Mono.Collections.Generic.Collection<Instruction> instructions)
        {
            var complexity = ExplorerAnalysisComplexities.GetValue(instructions, static body =>
            {
                int processStartCount = 0;
                foreach (var instruction in body)
                {
                    if (instruction.Operand is MethodReference method &&
                        method.DeclaringType?.FullName == "System.Diagnostics.Process" &&
                        method.Name == "Start")
                    {
                        processStartCount++;
                    }
                }

                long estimatedWork = (long)Math.Max(1, processStartCount) * Math.Max(1, body.Count);
                return new RestartAnalysisComplexity(estimatedWork <= MaxRestartReachabilityWork);
            });

            return complexity.IsWithinBudget;
        }

        private static bool IsSafeShellFolderLaunch(
            MethodReference processStartMethod,
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int processStartIndex,
            IReadOnlyList<ExceptionHandler> exceptionHandlers)
        {
            if (processStartMethod == null ||
                processStartMethod.Parameters.Count != 1 ||
                processStartMethod.Parameters[0].ParameterType.FullName != "System.Diagnostics.ProcessStartInfo" ||
                !InstructionValueResolver.TryResolveCallArgumentIdentity(processStartMethod, instructions,
                    processStartIndex, 0, exceptionHandlers, out var launchedStartInfoIdentity))
            {
                return false;
            }

            var checkedDirectoryTargets = new Dictionary<string, int>(StringComparer.Ordinal);
            string? fileNameTarget = null;
            bool useShell = false;
            bool setsArguments = false;
            int searchStart = Math.Max(0, processStartIndex - 40);
            for (int i = searchStart; i < processStartIndex; i++)
            {
                var instruction = instructions[i];
                if ((instruction.OpCode != OpCodes.Call && instruction.OpCode != OpCodes.Callvirt) ||
                    instruction.Operand is not MethodReference methodRef)
                {
                    continue;
                }

                if (methodRef.DeclaringType?.FullName == "System.IO.Directory" &&
                    (methodRef.Name == "Exists" || methodRef.Name == "CreateDirectory"))
                {
                    if (InstructionValueResolver.TryResolveCallArgumentDisplay(null, methodRef, instructions, i, 0,
                            out var directoryTarget))
                    {
                        bool validatesDirectory = methodRef.Name == "CreateDirectory"
                            ? HasStraightLineDominance(instructions, i, processStartIndex)
                            : IsTrueDirectoryExistsGuard(instructions, i, processStartIndex) ||
                              IsEnsureDirectoryGuard(instructions, i, processStartIndex, directoryTarget);
                        if (validatesDirectory &&
                            InstructionValueResolver.IsGuaranteedToExecuteBefore(
                                instructions, exceptionHandlers, i, processStartIndex))
                        {
                            checkedDirectoryTargets[directoryTarget] = i;
                        }
                    }

                    continue;
                }

                if (methodRef.DeclaringType?.FullName == "System.Diagnostics.ProcessStartInfo" &&
                    methodRef.Name == "set_FileName")
                {
                    if (HasMatchingReceiverIdentity(instructions, i, launchedStartInfoIdentity, exceptionHandlers) &&
                        HasStraightLineDominance(instructions, i, processStartIndex) &&
                        InstructionValueResolver.IsGuaranteedToExecuteBefore(
                            instructions, exceptionHandlers, i, processStartIndex) &&
                        InstructionValueResolver.TryResolveStackValueDisplay(null, instructions, i - 1,
                            out var resolvedFileName))
                    {
                        fileNameTarget = resolvedFileName;
                    }

                    continue;
                }

                if (methodRef.DeclaringType?.FullName == "System.Diagnostics.ProcessStartInfo" &&
                    methodRef.Name == "set_UseShellExecute")
                {
                    if (HasMatchingReceiverIdentity(instructions, i, launchedStartInfoIdentity, exceptionHandlers) &&
                        HasStraightLineDominance(instructions, i, processStartIndex) &&
                        InstructionValueResolver.IsGuaranteedToExecuteBefore(
                            instructions, exceptionHandlers, i, processStartIndex) &&
                        InstructionValueResolver.TryResolveStackValueDisplay(null, instructions, i - 1,
                            out var resolvedUseShell))
                    {
                        useShell = resolvedUseShell is "True" or "true" or "1";
                    }

                    continue;
                }

                if (methodRef.DeclaringType?.FullName == "System.Diagnostics.ProcessStartInfo" &&
                    methodRef.Name == "set_Arguments")
                {
                    if (HasMatchingReceiverIdentity(instructions, i, launchedStartInfoIdentity, exceptionHandlers))
                    {
                        setsArguments = true;
                    }
                }
            }

            return useShell &&
                   !setsArguments &&
                   fileNameTarget != null &&
                   !IsUnsafeShellTarget(fileNameTarget) &&
                   checkedDirectoryTargets.TryGetValue(fileNameTarget, out int validationIndex) &&
                   !HasStoredArgumentBetween(fileNameTarget, instructions, validationIndex, processStartIndex);
        }

        private static bool HasMatchingReceiverIdentity(
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int callIndex,
            string expectedIdentity,
            IReadOnlyList<ExceptionHandler> exceptionHandlers)
        {
            return InstructionValueResolver.TryResolveCallReceiverIdentity(instructions, callIndex,
                       exceptionHandlers, out var receiverIdentity) &&
                   receiverIdentity == expectedIdentity;
        }

        private static bool IsTrueDirectoryExistsGuard(
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int existsCallIndex,
            int processStartIndex)
        {
            int branchIndex = existsCallIndex + 1;
            if (branchIndex >= instructions.Count ||
                instructions[branchIndex].Operand is not Instruction branchTarget)
            {
                return false;
            }

            int targetIndex = instructions.IndexOf(branchTarget);
            var branchOp = instructions[branchIndex].OpCode;
            if (branchOp == OpCodes.Brfalse || branchOp == OpCodes.Brfalse_S)
            {
                return targetIndex > processStartIndex &&
                       HasStraightLineDominance(instructions, branchIndex, processStartIndex);
            }

            if (instructions[branchIndex].OpCode != OpCodes.Brtrue &&
                instructions[branchIndex].OpCode != OpCodes.Brtrue_S)
            {
                return false;
            }

            if (targetIndex <= branchIndex || targetIndex > processStartIndex ||
                !HasTerminatingFallthrough(instructions, branchIndex + 1, targetIndex) ||
                !HasStraightLineDominance(instructions, targetIndex, processStartIndex))
            {
                return false;
            }

            return true;
        }

        private static bool HasTerminatingFallthrough(
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int startIndex,
            int endIndex)
        {
            for (int i = startIndex; i < endIndex; i++)
            {
                var flowControl = instructions[i].OpCode.FlowControl;
                if (flowControl is FlowControl.Return or FlowControl.Throw)
                    return true;

                if (flowControl is FlowControl.Branch or FlowControl.Cond_Branch)
                    return false;
            }

            return false;
        }

        private static bool HasStoredArgumentBetween(
            string target,
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int startIndex,
            int endIndex)
        {
            const string prefix = "<arg ";
            int markerEnd = target.IndexOf('>', prefix.Length);
            if (!target.StartsWith(prefix, StringComparison.Ordinal) ||
                markerEnd < 0 ||
                !int.TryParse(target.Substring(prefix.Length, markerEnd - prefix.Length), out int argumentIndex))
            {
                return false;
            }

            for (int i = startIndex + 1; i < endIndex; i++)
            {
                var instruction = instructions[i];
                if ((instruction.OpCode != OpCodes.Starg && instruction.OpCode != OpCodes.Starg_S) ||
                    instruction.Operand is not ParameterDefinition parameter)
                {
                    continue;
                }

                int storedArgumentIndex = parameter.Index + (parameter.Method?.HasThis == true ? 1 : 0);
                if (storedArgumentIndex == argumentIndex)
                    return true;
            }

            return false;
        }

        private static bool HasStraightLineDominance(
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int validationIndex,
            int processStartIndex)
        {
            for (int i = validationIndex + 1; i < processStartIndex; i++)
            {
                var flowControl = instructions[i].OpCode.FlowControl;
                if (flowControl is FlowControl.Branch or FlowControl.Cond_Branch or
                    FlowControl.Return or FlowControl.Throw)
                {
                    return false;
                }
            }

            var indexes = InstructionValueResolver.GetInstructionIndexes(instructions);
            for (int i = 0; i < instructions.Count; i++)
            {
                if (instructions[i].Operand is Instruction target)
                {
                    if (indexes.TryGetValue(target, out int targetIndex) &&
                        targetIndex > validationIndex && targetIndex <= processStartIndex)
                        return false;
                }
                else if (instructions[i].Operand is Instruction[] targets)
                {
                    foreach (var switchTarget in targets)
                    {
                        if (switchTarget != null && indexes.TryGetValue(switchTarget, out int targetIndex) &&
                            targetIndex > validationIndex && targetIndex <= processStartIndex)
                            return false;
                    }
                }
            }

            return true;
        }

        private static bool IsEnsureDirectoryGuard(
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int existsCallIndex,
            int processStartIndex,
            string existsTarget)
        {
            if (!TryGetEnsureDirectoryJoin(instructions, existsCallIndex, out int branchIndex,
                    out int joinIndex) ||
                joinIndex >= processStartIndex ||
                !HasStraightLineDominance(instructions, joinIndex, processStartIndex))
            {
                return false;
            }

            bool createsMatchingDirectory = false;
            for (int i = branchIndex + 1; i < joinIndex; i++)
            {
                var flowControl = instructions[i].OpCode.FlowControl;
                if (flowControl is FlowControl.Branch or FlowControl.Cond_Branch or
                    FlowControl.Return or FlowControl.Throw)
                {
                    return false;
                }

                if ((instructions[i].OpCode == OpCodes.Call || instructions[i].OpCode == OpCodes.Callvirt) &&
                    instructions[i].Operand is MethodReference methodRef &&
                    methodRef.DeclaringType?.FullName == "System.IO.Directory" &&
                    methodRef.Name == "CreateDirectory" &&
                    InstructionValueResolver.TryResolveCallArgumentDisplay(null, methodRef, instructions, i, 0,
                        out var createTarget) &&
                    createTarget == existsTarget &&
                    HasStraightLineDominance(instructions, branchIndex, i))
                {
                    createsMatchingDirectory = true;
                }
            }

            return createsMatchingDirectory;
        }

        private static bool IsEnsureDirectoryGuard(
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int existsCallIndex,
            int processStartIndex,
            string existsIdentity,
            IReadOnlyList<ExceptionHandler> exceptionHandlers)
        {
            if (!TryGetEnsureDirectoryJoin(instructions, existsCallIndex, out int branchIndex,
                    out int joinIndex) ||
                joinIndex >= processStartIndex ||
                !HasStraightLineDominance(instructions, joinIndex, processStartIndex))
            {
                return false;
            }

            for (int i = branchIndex + 1; i < joinIndex; i++)
            {
                var flowControl = instructions[i].OpCode.FlowControl;
                if (flowControl is FlowControl.Branch or FlowControl.Cond_Branch or
                    FlowControl.Return or FlowControl.Throw)
                {
                    return false;
                }

                if ((instructions[i].OpCode == OpCodes.Call || instructions[i].OpCode == OpCodes.Callvirt) &&
                    instructions[i].Operand is MethodReference methodRef &&
                    methodRef.DeclaringType?.FullName == "System.IO.Directory" &&
                    methodRef.Name == "CreateDirectory" &&
                    InstructionValueResolver.TryResolveCallArgumentIdentity(methodRef, instructions, i, 0,
                        exceptionHandlers, out var createIdentity) &&
                    createIdentity.Equals(existsIdentity, StringComparison.Ordinal) &&
                    HasStraightLineDominance(instructions, branchIndex, i))
                {
                    return true;
                }
            }

            return false;
        }

        private static bool TryGetEnsureDirectoryJoin(
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int existsCallIndex,
            out int branchIndex,
            out int joinIndex)
        {
            branchIndex = existsCallIndex + 1;
            joinIndex = -1;
            if (branchIndex < instructions.Count &&
                (instructions[branchIndex].OpCode == OpCodes.Brtrue ||
                 instructions[branchIndex].OpCode == OpCodes.Brtrue_S) &&
                instructions[branchIndex].Operand is Instruction directJoin)
            {
                joinIndex = instructions.IndexOf(directJoin);
                return joinIndex > branchIndex;
            }

            if (existsCallIndex + 5 >= instructions.Count ||
                instructions[existsCallIndex + 1].OpCode != OpCodes.Ldc_I4_0 ||
                instructions[existsCallIndex + 2].OpCode != OpCodes.Ceq ||
                !TryGetStoredLocalIndex(instructions[existsCallIndex + 3], out int storedLocalIndex) ||
                !TryGetLoadedLocalIndex(instructions[existsCallIndex + 4], out int loadedLocalIndex) ||
                storedLocalIndex != loadedLocalIndex)
            {
                return false;
            }

            branchIndex = existsCallIndex + 5;
            if ((instructions[branchIndex].OpCode != OpCodes.Brfalse &&
                 instructions[branchIndex].OpCode != OpCodes.Brfalse_S) ||
                instructions[branchIndex].Operand is not Instruction normalizedJoin)
            {
                return false;
            }

            joinIndex = instructions.IndexOf(normalizedJoin);
            return joinIndex > branchIndex;
        }

        private static bool TryGetLoadedLocalIndex(Instruction instruction, out int localIndex)
        {
            localIndex = instruction.OpCode.Code switch
            {
                Code.Ldloc_0 => 0,
                Code.Ldloc_1 => 1,
                Code.Ldloc_2 => 2,
                Code.Ldloc_3 => 3,
                Code.Ldloc or Code.Ldloc_S when instruction.Operand is VariableDefinition variable => variable.Index,
                _ => -1
            };
            return localIndex >= 0;
        }

        private static bool TryGetStoredLocalIndex(Instruction instruction, out int localIndex)
        {
            localIndex = instruction.OpCode.Code switch
            {
                Code.Stloc_0 => 0,
                Code.Stloc_1 => 1,
                Code.Stloc_2 => 2,
                Code.Stloc_3 => 3,
                Code.Stloc or Code.Stloc_S when instruction.Operand is VariableDefinition variable => variable.Index,
                _ => -1
            };
            return localIndex >= 0;
        }

        private static bool IsUnsafeShellTarget(string target)
        {
            var normalized = target.Trim().Trim('"');
            if (normalized.Length == 0 ||
                normalized.IndexOf("<unknown", StringComparison.OrdinalIgnoreCase) >= 0 ||
                normalized.IndexOf("<dynamic", StringComparison.OrdinalIgnoreCase) >= 0 ||
                normalized.IndexOf("<field ", StringComparison.OrdinalIgnoreCase) >= 0 ||
                normalized.IndexOf("<static-field ", StringComparison.OrdinalIgnoreCase) >= 0 ||
                normalized.IndexOf("<local ", StringComparison.OrdinalIgnoreCase) >= 0 ||
                normalized.StartsWith(@"\\", StringComparison.Ordinal) ||
                normalized.Contains("://"))
            {
                return true;
            }

            int colonIndex = normalized.IndexOf(':');
            if (colonIndex >= 0 && !(colonIndex == 1 && char.IsLetter(normalized[0])))
            {
                return true;
            }

            return false;
        }

        private static bool HasPathManipulation(
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int strIndex,
            int callIndex)
        {
            for (int i = strIndex + 1; i < callIndex; i++)
            {
                var inst = instructions[i];

                if (inst.OpCode == Mono.Cecil.Cil.OpCodes.Call || inst.OpCode == Mono.Cecil.Cil.OpCodes.Callvirt)
                {
                    if (inst.Operand is MethodReference methodRef)
                    {
                        var typeName = methodRef.DeclaringType?.FullName ?? "";
                        var methodName = methodRef.Name ?? "";

                        if ((typeName == "System.String" &&
                             (methodName == "Concat" || methodName == "Format" || methodName == "Replace")) ||
                            (typeName == "System.IO.Path" &&
                             (methodName == "Combine" || methodName == "Join" || methodName == "GetFullPath")))
                        {
                            return true;
                        }
                    }
                }
            }

            return false;
        }

        private static bool IsCurrentProcessRestart(
            MethodReference processStartMethod,
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int processStartIndex,
            IReadOnlyList<ExceptionHandler> exceptionHandlers)
        {
            bool allowDetachedFrameworkReferences = processStartMethod?.DeclaringType?.Scope == null &&
                                                    processStartMethod?.Module == null;

            if (processStartMethod == null ||
                !IsRestartAnalysisWithinBudget(instructions) ||
                !TryResolveLaunchedTargetIdentity(processStartMethod, instructions, processStartIndex,
                    exceptionHandlers,
                    out var launchedTargetIdentity))
            {
                return false;
            }

            int searchStart = Math.Max(0, processStartIndex - 40);
            for (int getFileNameIndex = searchStart; getFileNameIndex < processStartIndex; getFileNameIndex++)
            {
                if (!launchedTargetIdentity.Equals($"call:{getFileNameIndex}", StringComparison.Ordinal) ||
                    instructions[getFileNameIndex].Operand is not MethodReference getFileName ||
                    !InstructionValueResolver.IsTrustedFrameworkMethod(getFileName,
                        "System.Diagnostics.ProcessModule", "get_FileName", allowDetachedFrameworkReferences) ||
                    !InstructionValueResolver.TryResolveCallReceiverIdentity(instructions, getFileNameIndex,
                        exceptionHandlers, out var mainModuleIdentity) ||
                    !TryGetCallProducerIndex(mainModuleIdentity, out int getMainModuleIndex) ||
                    instructions[getMainModuleIndex].Operand is not MethodReference getMainModule ||
                    !InstructionValueResolver.IsTrustedFrameworkMethod(getMainModule,
                        "System.Diagnostics.Process", "get_MainModule", allowDetachedFrameworkReferences) ||
                    !InstructionValueResolver.TryResolveCallReceiverIdentity(instructions, getMainModuleIndex,
                        exceptionHandlers, out var currentProcessIdentity) ||
                    !TryGetCallProducerIndex(currentProcessIdentity, out int getCurrentProcessIndex) ||
                    instructions[getCurrentProcessIndex].Operand is not MethodReference getCurrentProcess ||
                    !InstructionValueResolver.IsTrustedFrameworkMethod(getCurrentProcess,
                        "System.Diagnostics.Process", "GetCurrentProcess", allowDetachedFrameworkReferences))
                {
                    continue;
                }

                for (int i = getFileNameIndex + 1; i < processStartIndex; i++)
                {
                    var inst = instructions[i];
                    if (inst.OpCode != Mono.Cecil.Cil.OpCodes.Call &&
                        inst.OpCode != Mono.Cecil.Cil.OpCodes.Callvirt)
                        continue;

                    if (inst.Operand is MethodReference methodRef)
                    {
                        var typeName = methodRef.DeclaringType?.FullName ?? "";
                        var methodName = methodRef.Name ?? "";

                        if ((typeName == "System.String" &&
                             (methodName == "Concat" || methodName == "Format" || methodName == "Replace")) ||
                            (typeName == "System.IO.Path" &&
                             (methodName == "Combine" || methodName == "Join")))
                        {
                            return false;
                        }
                    }
                }

                return true;
            }

            return false;
        }

        internal static bool IsRestartAnalysisWithinBudget(
            Mono.Collections.Generic.Collection<Instruction> instructions)
        {
            var complexity = RestartAnalysisComplexities.GetValue(instructions, static body =>
            {
                int processStartCount = 0;
                int candidateCallCount = 0;
                foreach (var instruction in body)
                {
                    if (instruction.Operand is not MethodReference method)
                        continue;

                    candidateCallCount++;

                    if (method.DeclaringType?.FullName == "System.Diagnostics.Process" &&
                        method.Name == "Start")
                    {
                        processStartCount++;
                    }
                }

                long estimatedWork = (long)Math.Max(1, processStartCount) *
                                     Math.Max(1, candidateCallCount) *
                                     Math.Max(1, candidateCallCount) *
                                     Math.Max(1, body.Count);
                return new RestartAnalysisComplexity(estimatedWork <= MaxRestartReachabilityWork);
            });

            return complexity.IsWithinBudget;
        }

        private sealed class RestartAnalysisComplexity
        {
            public RestartAnalysisComplexity(bool isWithinBudget)
            {
                IsWithinBudget = isWithinBudget;
            }

            public bool IsWithinBudget { get; }
        }

        private static bool TryResolveLaunchedTargetIdentity(
            MethodReference processStartMethod,
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int processStartIndex,
            IReadOnlyList<ExceptionHandler> exceptionHandlers,
            out string targetIdentity)
        {
            targetIdentity = string.Empty;

            if (processStartMethod.Parameters.Count > 0 &&
                processStartMethod.Parameters[0].ParameterType.FullName != "System.Diagnostics.ProcessStartInfo")
            {
                return InstructionValueResolver.TryResolveCallArgumentIdentity(processStartMethod, instructions,
                    processStartIndex, 0, exceptionHandlers, out targetIdentity);
            }

            string startInfoIdentity;
            string launchedProcessIdentity = string.Empty;
            if (processStartMethod.Parameters.Count > 0)
            {
                if (!InstructionValueResolver.TryResolveCallArgumentIdentity(processStartMethod, instructions,
                        processStartIndex, 0, exceptionHandlers, out startInfoIdentity))
                {
                    return false;
                }
            }
            else
            {
                if (!processStartMethod.HasThis ||
                    !InstructionValueResolver.TryResolveCallReceiverIdentity(instructions, processStartIndex,
                        exceptionHandlers, out launchedProcessIdentity))
                {
                    return false;
                }

                startInfoIdentity = string.Empty;
                for (int i = processStartIndex - 1; i >= Math.Max(0, processStartIndex - 80); i--)
                {
                    if (instructions[i].Operand is not MethodReference setter ||
                        setter.DeclaringType?.FullName != "System.Diagnostics.Process" ||
                        setter.Name != "set_StartInfo" ||
                        !InstructionValueResolver.TryResolveCallReceiverIdentity(instructions, i,
                            exceptionHandlers, out var receiverIdentity) ||
                        !receiverIdentity.Equals(launchedProcessIdentity, StringComparison.Ordinal) ||
                        !InstructionValueResolver.TryResolveCallArgumentIdentity(setter, instructions, i, 0,
                            exceptionHandlers, out var candidateStartInfoIdentity) ||
                        !InstructionValueResolver.IsGuaranteedToExecuteBefore(
                            instructions, exceptionHandlers, i, processStartIndex) ||
                        HasLaterStartInfoWrite(
                            launchedProcessIdentity, instructions, exceptionHandlers, i, processStartIndex))
                    {
                        continue;
                    }

                    startInfoIdentity = candidateStartInfoIdentity;
                    break;
                }

            }

            var matchingFileNameSetters = new HashSet<Instruction>();
            for (int i = processStartIndex - 1; i >= Math.Max(0, processStartIndex - 80); i--)
            {
                if (instructions[i].Operand is not MethodReference setter ||
                    setter.DeclaringType?.FullName != "System.Diagnostics.ProcessStartInfo" ||
                    setter.Name != "set_FileName" ||
                    !InstructionValueResolver.TryResolveCallReceiverIdentity(instructions, i,
                        exceptionHandlers, out var receiverIdentity) ||
                    !IsMatchingStartInfoReceiver(receiverIdentity, startInfoIdentity, launchedProcessIdentity,
                        instructions, exceptionHandlers, i, processStartIndex))
                {
                    continue;
                }

                matchingFileNameSetters.Add(instructions[i]);
                if (!InstructionValueResolver.IsGuaranteedToExecuteBefore(
                        instructions, exceptionHandlers, i, processStartIndex) ||
                    HasLaterFileNameWrite(startInfoIdentity, launchedProcessIdentity, instructions,
                        exceptionHandlers, i, processStartIndex))
                {
                    continue;
                }

                return InstructionValueResolver.TryResolveCallArgumentIdentity(setter, instructions, i, 0,
                    exceptionHandlers, out targetIdentity);
            }

            if (matchingFileNameSetters.Count > 1 &&
                InstructionValueResolver.TryResolveEquivalentCallArgumentReachingDefinitions(
                    instructions, exceptionHandlers, processStartIndex,
                    matchingFileNameSetters.Contains, 0, out var equivalentTargetIdentity))
            {
                int earliestSetterIndex = matchingFileNameSetters.Min(instructions.IndexOf);
                if (!HasLaterFileNameWrite(startInfoIdentity, launchedProcessIdentity, instructions,
                        exceptionHandlers, earliestSetterIndex, processStartIndex))
                {
                    targetIdentity = equivalentTargetIdentity;
                    return true;
                }
            }

            if (TryGetProducerIndex(startInfoIdentity, "new:", out int constructorIndex) &&
                instructions[constructorIndex].OpCode == OpCodes.Newobj &&
                instructions[constructorIndex].Operand is MethodReference constructor &&
                constructor.DeclaringType?.FullName == "System.Diagnostics.ProcessStartInfo" &&
                constructor.Parameters.Count > 0 &&
                constructor.Parameters[0].ParameterType.FullName == "System.String" &&
                !HasLaterFileNameWrite(startInfoIdentity, launchedProcessIdentity, instructions,
                    exceptionHandlers, constructorIndex, processStartIndex))
            {
                return InstructionValueResolver.TryResolveCallArgumentIdentity(constructor, instructions,
                    constructorIndex, 0, exceptionHandlers, out targetIdentity);
            }

            return false;
        }

        private static bool TryResolveLaunchedArgumentsDisplay(
            MethodDefinition? containingMethod,
            MethodReference processStartMethod,
            Mono.Collections.Generic.Collection<Instruction> instructions,
            int processStartIndex,
            IReadOnlyList<ExceptionHandler> exceptionHandlers,
            out string argumentsDisplay)
        {
            argumentsDisplay = "<unknown/no-arguments>";
            if (processStartMethod.Parameters.Count != 0 || !processStartMethod.HasThis ||
                !InstructionValueResolver.TryResolveCallReceiverIdentity(instructions, processStartIndex,
                    exceptionHandlers, out var launchedProcessIdentity))
            {
                return false;
            }

            string startInfoIdentity = string.Empty;
            var matchingArgumentSetters = new HashSet<Instruction>();
            for (int i = processStartIndex - 1; i >= Math.Max(0, processStartIndex - 80); i--)
            {
                if (instructions[i].Operand is not MethodReference setter ||
                    setter.DeclaringType?.FullName != "System.Diagnostics.Process" ||
                    setter.Name != "set_StartInfo" ||
                    !InstructionValueResolver.TryResolveCallReceiverIdentity(instructions, i,
                        exceptionHandlers, out var receiverIdentity) ||
                    !receiverIdentity.Equals(launchedProcessIdentity, StringComparison.Ordinal) ||
                    !InstructionValueResolver.TryResolveCallArgumentIdentity(setter, instructions, i, 0,
                        exceptionHandlers, out var candidateStartInfoIdentity) ||
                    !InstructionValueResolver.IsGuaranteedToExecuteBefore(
                        instructions, exceptionHandlers, i, processStartIndex) ||
                    HasLaterStartInfoWrite(
                        launchedProcessIdentity, instructions, exceptionHandlers, i, processStartIndex))
                {
                    continue;
                }

                startInfoIdentity = candidateStartInfoIdentity;
                break;
            }

            for (int i = processStartIndex - 1; i >= Math.Max(0, processStartIndex - 80); i--)
            {
                if (instructions[i].Operand is not MethodReference setter ||
                    setter.DeclaringType?.FullName != "System.Diagnostics.ProcessStartInfo" ||
                    setter.Name != "set_Arguments" ||
                    !InstructionValueResolver.TryResolveCallReceiverIdentity(instructions, i,
                        exceptionHandlers, out var receiverIdentity) ||
                    !IsMatchingStartInfoReceiver(receiverIdentity, startInfoIdentity, launchedProcessIdentity,
                        instructions, exceptionHandlers, i, processStartIndex))
                {
                    continue;
                }

                matchingArgumentSetters.Add(instructions[i]);
            }

            if (matchingArgumentSetters.Count > 0 &&
                InstructionValueResolver.TryResolveCallArgumentReachingDefinitionDisplays(
                    containingMethod, instructions, exceptionHandlers, processStartIndex,
                    matchingArgumentSetters.Contains, 0, out var displays))
            {
                argumentsDisplay = string.Join(" | ", displays);
                return true;
            }

            if (TryGetProducerIndex(startInfoIdentity, "new:", out int constructorIndex) &&
                instructions[constructorIndex].OpCode == OpCodes.Newobj &&
                instructions[constructorIndex].Operand is MethodReference constructor &&
                constructor.DeclaringType?.FullName == "System.Diagnostics.ProcessStartInfo" &&
                constructor.Parameters.Count > 1 &&
                constructor.Parameters[1].ParameterType.FullName == "System.String")
            {
                return InstructionValueResolver.TryResolveCallArgumentDisplay(containingMethod, constructor,
                    instructions, constructorIndex, 1, exceptionHandlers, out argumentsDisplay);
            }

            return false;
        }

        private static bool HasLaterStartInfoWrite(
            string launchedProcessIdentity,
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            IReadOnlyList<ExceptionHandler> exceptionHandlers,
            int assignmentIndex,
            int processStartIndex)
        {
            for (int i = 0; i < instructions.Count; i++)
            {
                if (i == assignmentIndex ||
                    instructions[i].Operand is not MethodReference setter ||
                    setter.DeclaringType?.FullName != "System.Diagnostics.Process" ||
                    setter.Name != "set_StartInfo" ||
                    !InstructionValueResolver.CanExecuteBetween(
                        instructions, exceptionHandlers, assignmentIndex, i, processStartIndex))
                {
                    continue;
                }

                if (!InstructionValueResolver.TryResolveCallReceiverIdentity(
                        instructions, i, exceptionHandlers, out var receiverIdentity) ||
                    receiverIdentity.Equals(launchedProcessIdentity, StringComparison.Ordinal))
                    return true;
            }

            return false;
        }

        private static bool HasLaterFileNameWrite(
            string assignedStartInfoIdentity,
            string launchedProcessIdentity,
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            IReadOnlyList<ExceptionHandler> exceptionHandlers,
            int assignmentIndex,
            int processStartIndex)
        {
            bool processStateEscapedBeforeAssignment =
                assignedStartInfoIdentity.StartsWith("argument:", StringComparison.Ordinal) ||
                launchedProcessIdentity.StartsWith("argument:", StringComparison.Ordinal);
            for (int i = 0; i < instructions.Count; i++)
            {
                if (i == assignmentIndex || i == processStartIndex)
                    continue;

                bool isEscapeStore = instructions[i].OpCode.Code is Code.Stfld or Code.Stsfld or Code.Stelem_Ref;
                bool isMethodCall = instructions[i].Operand is MethodReference;
                if (!isEscapeStore && !isMethodCall)
                    continue;

                if (isEscapeStore)
                {
                    bool precedesSafeAssignment = i < assignmentIndex;
                    int reachabilityStart = precedesSafeAssignment ? i : assignmentIndex;
                    if (!InstructionValueResolver.CanExecuteBetween(
                            instructions, exceptionHandlers, reachabilityStart, i, processStartIndex))
                    {
                        continue;
                    }

                    if (!InstructionValueResolver.TryResolveStoredValueIdentity(
                            instructions, i, exceptionHandlers, out var escapedIdentity))
                    {
                        if (!precedesSafeAssignment)
                            return true;

                        continue;
                    }

                    if (IsMatchingStartInfoReceiver(escapedIdentity, assignedStartInfoIdentity,
                            launchedProcessIdentity, instructions, exceptionHandlers, i, processStartIndex))
                    {
                        if (precedesSafeAssignment)
                        {
                            processStateEscapedBeforeAssignment = true;
                            continue;
                        }

                        return true;
                    }

                    continue;
                }

                if (!InstructionValueResolver.CanExecuteBetween(
                        instructions, exceptionHandlers, assignmentIndex, i, processStartIndex) ||
                    instructions[i].Operand is not MethodReference calledMethod)
                {
                    continue;
                }

                if (calledMethod.DeclaringType?.FullName == "System.Diagnostics.ProcessStartInfo" &&
                    calledMethod.Name != "set_FileName")
                {
                    if (processStateEscapedBeforeAssignment &&
                        !IsKnownProcessConfigurationMethod(calledMethod))
                    {
                        return true;
                    }

                    continue;
                }

                if (calledMethod.DeclaringType?.FullName == "System.Diagnostics.Process" &&
                    calledMethod.Name == "set_StartInfo" &&
                    launchedProcessIdentity.Length > 0 &&
                    InstructionValueResolver.TryResolveCallReceiverIdentity(
                        instructions, i, exceptionHandlers, out var bindingReceiverIdentity) &&
                    bindingReceiverIdentity.Equals(launchedProcessIdentity, StringComparison.Ordinal) &&
                    InstructionValueResolver.TryResolveCallArgumentIdentity(
                        calledMethod, instructions, i, 0, exceptionHandlers, out var boundStartInfoIdentity) &&
                    IsMatchingStartInfoReceiver(boundStartInfoIdentity, assignedStartInfoIdentity,
                        launchedProcessIdentity, instructions, exceptionHandlers, i, processStartIndex))
                {
                    continue;
                }

                if (processStateEscapedBeforeAssignment &&
                    !IsKnownProcessConfigurationMethod(calledMethod))
                {
                    return true;
                }

                for (int argumentIndex = 0; argumentIndex < calledMethod.Parameters.Count; argumentIndex++)
                {
                    if (InstructionValueResolver.TryResolveCallArgumentIdentity(calledMethod, instructions, i,
                            argumentIndex, exceptionHandlers, out var argumentIdentity))
                    {
                        if (IsMatchingStartInfoReceiver(argumentIdentity, assignedStartInfoIdentity,
                                launchedProcessIdentity, instructions, exceptionHandlers, i, processStartIndex))
                        {
                            return true;
                        }
                    }
                    else if (CanPotentiallyAliasProcessState(calledMethod.Parameters[argumentIndex].ParameterType))
                    {
                        return true;
                    }
                }

                if (calledMethod.HasThis &&
                    calledMethod.DeclaringType?.FullName is not
                        ("System.Diagnostics.Process" or "System.Diagnostics.ProcessStartInfo") &&
                    InstructionValueResolver.TryResolveCallReceiverIdentity(
                        instructions, i, exceptionHandlers, out var callReceiverIdentity) &&
                    IsMatchingStartInfoReceiver(callReceiverIdentity, assignedStartInfoIdentity,
                        launchedProcessIdentity, instructions, exceptionHandlers, i, processStartIndex))
                {
                    return true;
                }

                if (calledMethod.DeclaringType?.FullName != "System.Diagnostics.ProcessStartInfo" ||
                    calledMethod.Name != "set_FileName")
                {
                    continue;
                }

                if (!InstructionValueResolver.TryResolveCallReceiverIdentity(
                        instructions, i, exceptionHandlers, out var receiverIdentity))
                    return true;

                if (IsMatchingStartInfoReceiver(receiverIdentity, assignedStartInfoIdentity,
                        launchedProcessIdentity, instructions, exceptionHandlers, i, processStartIndex))
                {
                    return true;
                }
            }

            return false;
        }

        private static bool IsKnownProcessConfigurationMethod(MethodReference method)
        {
            if (method.DeclaringType?.FullName == "System.Diagnostics.ProcessStartInfo")
            {
                return InstructionValueResolver.IsTrustedFrameworkMethod(method,
                    "System.Diagnostics.ProcessStartInfo", method.Name, allowDetachedReference: true);
            }

            return InstructionValueResolver.IsTrustedFrameworkMethod(method,
                       "System.Diagnostics.Process", "GetCurrentProcess", allowDetachedReference: true) ||
                   InstructionValueResolver.IsTrustedFrameworkMethod(method,
                       "System.Diagnostics.Process", "get_MainModule", allowDetachedReference: true) ||
                   InstructionValueResolver.IsTrustedFrameworkMethod(method,
                       "System.Diagnostics.ProcessModule", "get_FileName", allowDetachedReference: true) ||
                   InstructionValueResolver.IsTrustedFrameworkMethod(method,
                       "System.Diagnostics.Process", "get_StartInfo", allowDetachedReference: true) ||
                   InstructionValueResolver.IsTrustedFrameworkMethod(method,
                       "System.Diagnostics.Process", "set_StartInfo", allowDetachedReference: true);
        }

        private static bool CanPotentiallyAliasProcessState(TypeReference parameterType)
        {
            while (parameterType is ByReferenceType byReferenceType)
                parameterType = byReferenceType.ElementType;

            return !parameterType.IsValueType &&
                   parameterType.FullName != "System.String";
        }

        private static bool IsMatchingStartInfoReceiver(
            string receiverIdentity,
            string assignedStartInfoIdentity,
            string launchedProcessIdentity,
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            IReadOnlyList<ExceptionHandler> exceptionHandlers,
            int fileNameSetterIndex,
            int processStartIndex)
        {
            if (assignedStartInfoIdentity.Length > 0 &&
                receiverIdentity.Equals(assignedStartInfoIdentity, StringComparison.Ordinal))
            {
                return true;
            }

            if (launchedProcessIdentity.Length > 0 &&
                receiverIdentity.Equals(launchedProcessIdentity, StringComparison.Ordinal))
            {
                return true;
            }

            if (AreEquivalentStartInfoGetterIdentities(receiverIdentity, assignedStartInfoIdentity,
                    instructions, exceptionHandlers))
            {
                return true;
            }

            if (launchedProcessIdentity.Length == 0 ||
                !TryGetCallProducerIndex(receiverIdentity, out int getterIndex) ||
                getterIndex >= fileNameSetterIndex ||
                instructions[getterIndex].Operand is not MethodReference getter ||
                getter.DeclaringType?.FullName != "System.Diagnostics.Process" ||
                getter.Name != "get_StartInfo" ||
                !InstructionValueResolver.TryResolveCallReceiverIdentity(instructions, getterIndex,
                    exceptionHandlers, out var getterReceiverIdentity) ||
                !getterReceiverIdentity.Equals(launchedProcessIdentity, StringComparison.Ordinal))
            {
                return false;
            }

            for (int i = 0; i < instructions.Count; i++)
            {
                if (instructions[i].Operand is not MethodReference setter ||
                    setter.DeclaringType?.FullName != "System.Diagnostics.Process" ||
                    setter.Name != "set_StartInfo" ||
                    !InstructionValueResolver.CanExecuteBetween(
                        instructions, exceptionHandlers, getterIndex, i, processStartIndex))
                {
                    continue;
                }

                if (!InstructionValueResolver.TryResolveCallReceiverIdentity(instructions, i,
                        exceptionHandlers, out var setterReceiverIdentity) ||
                    setterReceiverIdentity.Equals(launchedProcessIdentity, StringComparison.Ordinal))
                    return false;
            }

            return true;
        }

        private static bool AreEquivalentStartInfoGetterIdentities(
            string leftIdentity,
            string rightIdentity,
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            IReadOnlyList<ExceptionHandler> exceptionHandlers)
        {
            return TryGetCallProducerIndex(leftIdentity, out int leftGetterIndex) &&
                   TryGetCallProducerIndex(rightIdentity, out int rightGetterIndex) &&
                   leftGetterIndex >= 0 && leftGetterIndex < instructions.Count &&
                   rightGetterIndex >= 0 && rightGetterIndex < instructions.Count &&
                   instructions[leftGetterIndex].Operand is MethodReference leftGetter &&
                   instructions[rightGetterIndex].Operand is MethodReference rightGetter &&
                   InstructionValueResolver.IsTrustedFrameworkMethod(leftGetter,
                       "System.Diagnostics.Process", "get_StartInfo", allowDetachedReference: true) &&
                   InstructionValueResolver.IsTrustedFrameworkMethod(rightGetter,
                       "System.Diagnostics.Process", "get_StartInfo", allowDetachedReference: true) &&
                   InstructionValueResolver.TryResolveCallReceiverIdentity(
                       instructions, leftGetterIndex, exceptionHandlers, out var leftReceiverIdentity) &&
                   InstructionValueResolver.TryResolveCallReceiverIdentity(
                       instructions, rightGetterIndex, exceptionHandlers, out var rightReceiverIdentity) &&
                   leftReceiverIdentity.Equals(rightReceiverIdentity, StringComparison.Ordinal);
        }

        private static bool TryGetCallProducerIndex(string identity, out int producerIndex)
        {
            return TryGetProducerIndex(identity, "call:", out producerIndex);
        }

        private static bool TryGetProducerIndex(string identity, string prefix, out int producerIndex)
        {
            producerIndex = -1;
            return identity.StartsWith(prefix, StringComparison.Ordinal) &&
                   int.TryParse(identity.AsSpan(prefix.Length), out producerIndex);
        }

        private string ExtractProcessTarget(
            MethodDefinition? containingMethod,
            MethodReference method,
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int processStartIndex, Action? reportLimit = null)
        {
            if (InstructionValueResolver.TryResolveProcessTargetWithLimits(containingMethod, method, instructions,
                    processStartIndex, out string target, _resolutionLimits, reportLimit))
            {
                return target;
            }

            IReadOnlyList<ExceptionHandler> exceptionHandlers = containingMethod?.Body != null
                ? containingMethod.Body.ExceptionHandlers.ToArray()
                : Array.Empty<ExceptionHandler>();
            if (TryResolveLaunchedTargetIdentity(method, instructions, processStartIndex, exceptionHandlers,
                    out var targetIdentity) &&
                InstructionValueResolver.TryResolveIdentityDisplay(containingMethod, instructions, targetIdentity,
                    out var targetDisplay))
            {
                return InstructionValueResolver.FormatProcessTargetDisplay(targetDisplay);
            }

            return "<unknown/non-literal>";
        }

        private string ExtractProcessArguments(
            MethodDefinition? containingMethod,
            MethodReference calledMethod,
            Mono.Collections.Generic.Collection<Mono.Cecil.Cil.Instruction> instructions,
            int processStartIndex, Action? reportLimit = null)
        {
            if (InstructionValueResolver.TryResolveProcessArgumentsWithLimits(containingMethod, calledMethod, instructions,
                    processStartIndex, out string arguments, _resolutionLimits, reportLimit))
            {
                return arguments;
            }

            IReadOnlyList<ExceptionHandler> exceptionHandlers = containingMethod?.Body != null
                ? containingMethod.Body.ExceptionHandlers.ToArray()
                : Array.Empty<ExceptionHandler>();
            if (TryResolveLaunchedArgumentsDisplay(containingMethod, calledMethod, instructions,
                    processStartIndex, exceptionHandlers, out arguments))
            {
                return arguments;
            }

            return "<unknown/no-arguments>";
        }

        private static bool HasProcessStartInfoSetter(
            Mono.Collections.Generic.Collection<Instruction> instructions,
            int processStartIndex,
            string setterName)
        {
            int searchStart = Math.Max(0, processStartIndex - 400);

            for (int i = processStartIndex - 1; i >= searchStart; i--)
            {
                var instruction = instructions[i];
                if ((instruction.OpCode != OpCodes.Call && instruction.OpCode != OpCodes.Callvirt) ||
                    instruction.Operand is not MethodReference methodRef)
                {
                    continue;
                }

                if (methodRef.DeclaringType?.FullName == "System.Diagnostics.ProcessStartInfo" &&
                    methodRef.Name == setterName)
                {
                    return true;
                }
            }

            return false;
        }

        private static readonly HashSet<string> ScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
        {
            ".bat", ".cmd", ".ps1", ".psm1", ".sh", ".bash", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".py"
        };

        private static readonly HashSet<string> ScriptInterpreters = new(StringComparer.OrdinalIgnoreCase)
        {
            "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe", "wscript", "wscript.exe",
            "cscript", "cscript.exe", "mshta", "mshta.exe", "bash", "bash.exe", "sh", "zsh", "python", "python.exe",
            "python3", "env"
        };

        private static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
        {
            ".exe", ".dll", ".scr", ".msi", ".lnk", ".app", ".appimage", ".bin", ".elf"
        };

        private static readonly HashSet<string> DocumentExtensions = new(StringComparer.OrdinalIgnoreCase)
        {
            ".txt", ".log", ".json", ".xml", ".cfg", ".ini", ".yaml", ".yml", ".csv", ".md", ".pdf", ".png",
            ".jpg", ".jpeg", ".gif", ".lua", ".luau", ".dat", ".zip", ".7z"
        };

        private const string PossibleValuesMarker = "[Possible values:";

        private static readonly Regex UrlSchemePattern = new(@"^[a-z][a-z0-9+.-]*:(//|[a-z0-9])",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));

        private static readonly Regex BareDomainPattern = new(
            @"^([a-z0-9-]+\.)+[a-z]{2,24}(:[0-9]{1,5})?([/?#].*)?$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));

        internal static FindingAttributes CreateFindingAttributes(
            string target,
            string arguments,
            IEnumerable<string> indicators,
            string? riskReason)
        {
            var cleanTarget = CleanResolvedValue(target);
            var cleanArguments = CleanResolvedValue(arguments);
            if (cleanArguments != null && IsUnresolvedValue(cleanArguments) &&
                cleanArguments.Contains("no-arguments", StringComparison.Ordinal))
            {
                cleanArguments = null;
            }

            return new FindingAttributes
            {
                Target = cleanTarget,
                TargetKind = cleanTarget == null ? null : ClassifyTarget(cleanTarget),
                TargetCandidates = cleanTarget == null ? new List<string>() : ExtractTargetCandidates(cleanTarget),
                Arguments = cleanArguments,
                Indicators = indicators.ToList(),
                RiskReason = string.IsNullOrWhiteSpace(riskReason) ? null : riskReason
            };
        }

        internal static FindingTargetKind ClassifyTarget(string target)
        {
            var value = target.Trim().Trim('"', '\'').Trim();
            if (value.Length == 0)
                return FindingTargetKind.Unresolved;

            if (IsUnresolvedValue(value))
            {
                // A runtime placeholder followed by a literal path (for example "<dynamic>/Plugins")
                // is classified by the literal tail as a rooted path.
                var tail = GetLiteralPathTail(value);
                if (tail != null)
                    return ClassifyTarget("/" + tail.TrimStart('/', '\\'));

                // Ambiguous values take the candidates' kind when every concrete candidate agrees.
                var candidateKinds = ExtractTargetCandidates(value)
                    .Select(ClassifyTarget)
                    .Distinct()
                    .ToList();
                return candidateKinds.Count == 1 ? candidateKinds[0] : FindingTargetKind.Unresolved;
            }

            var normalizedPath = value.Replace('\\', '/');
            var fileName = normalizedPath.Contains('/') ? normalizedPath[(normalizedPath.LastIndexOf('/') + 1)..] : normalizedPath;
            if (ScriptInterpreters.Contains(fileName))
                return FindingTargetKind.Script;

            var isDrivePath = value.Length > 2 && value[1] == ':' && (value[2] == '\\' || value[2] == '/');
            if (!isDrivePath && UrlSchemePattern.IsMatch(value))
                return FindingTargetKind.Url;

            var extensionIndex = fileName.LastIndexOf('.');
            var extension = extensionIndex >= 0 ? fileName[extensionIndex..].Split('?', '#')[0] : string.Empty;
            if (ScriptExtensions.Contains(extension))
                return FindingTargetKind.Script;

            if (ExecutableExtensions.Contains(extension))
                return FindingTargetKind.Executable;

            if (DocumentExtensions.Contains(extension))
                return FindingTargetKind.Path;

            var looksLikePath = isDrivePath || normalizedPath.StartsWith("/", StringComparison.Ordinal) ||
                                normalizedPath.StartsWith("./", StringComparison.Ordinal);
            if (!looksLikePath && BareDomainPattern.IsMatch(value))
                return FindingTargetKind.Url;

            if (looksLikePath && extension.Length == 0)
                return FindingTargetKind.Path;

            return FindingTargetKind.Executable;
        }

        internal static List<string> ExtractTargetCandidates(string target)
        {
            var markerIndex = target.IndexOf(PossibleValuesMarker, StringComparison.Ordinal);
            if (markerIndex < 0)
                return new List<string>();

            var start = markerIndex + PossibleValuesMarker.Length;
            var end = target.LastIndexOf(']');
            if (end <= start)
                return new List<string>();

            return target[start..end]
                .Split(new[] { " | " }, StringSplitOptions.RemoveEmptyEntries)
                .Select(static candidate => candidate.Trim())
                .Where(static candidate => !candidate.StartsWith("<null>", StringComparison.Ordinal) &&
                                           !candidate.StartsWith("<unknown", StringComparison.Ordinal))
                .Select(static candidate => candidate.Trim('"'))
                .Where(static candidate => candidate.Length > 0)
                .Distinct(StringComparer.Ordinal)
                .ToList();
        }

        private static string? GetLiteralPathTail(string value)
        {
            if (value.Contains(PossibleValuesMarker, StringComparison.Ordinal))
                return null;

            var closeIndex = value.IndexOf('>');
            if (closeIndex < 0 || closeIndex == value.Length - 1)
                return null;

            var tail = value[(closeIndex + 1)..];
            return tail.StartsWith("/", StringComparison.Ordinal) || tail.StartsWith("\\", StringComparison.Ordinal)
                ? tail
                : null;
        }

        private static bool IsUnresolvedValue(string value) =>
            value.StartsWith("<", StringComparison.Ordinal) && value.Contains('>');

        private static string? CleanResolvedValue(string? value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return null;

            var trimmed = value.Trim();
            if (trimmed.Length >= 2 && trimmed[0] == '"' && trimmed[^1] == '"')
                trimmed = trimmed[1..^1];

            return trimmed.Length == 0 ? null : trimmed;
        }

        private static void AddProcessStartInfoIndicators(
            List<string> indicators,
            bool useShellExecute,
            bool createNoWindow,
            bool windowStyleHidden,
            bool workingDirectoryIsTemp,
            bool hasUseShellExecuteIndicator,
            bool hasCreateNoWindowIndicator,
            bool hasWindowStyleIndicator,
            bool hasWorkingDirectoryIndicator)
        {
            if (useShellExecute)
                indicators.Add("UseShellExecute=true");
            else if (hasUseShellExecuteIndicator)
                indicators.Add("UseShellExecute set");

            if (createNoWindow)
                indicators.Add("CreateNoWindow=true");
            else if (hasCreateNoWindowIndicator)
                indicators.Add("CreateNoWindow set");

            if (windowStyleHidden)
                indicators.Add("WindowStyle=Hidden");
            else if (hasWindowStyleIndicator)
                indicators.Add("WindowStyle set");

            if (workingDirectoryIsTemp)
                indicators.Add("WorkingDirectory=Temp");
            else if (hasWorkingDirectoryIndicator)
                indicators.Add("WorkingDirectory set");
        }
    }
}
