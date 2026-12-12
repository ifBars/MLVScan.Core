using System.Text;
using MLVScan.Abstractions;
using Mono.Cecil;
using Mono.Cecil.Cil;
using MLVScan.Services.DataFlow;
using MLVScan.Services.Helpers;

namespace MLVScan.Models.Rules;

/// <summary>
/// Correlates high-risk payload delivery, persistence, and execution operations that are deliberately
/// split across sibling helper methods or compiler-generated async state machines.
/// </summary>
public sealed class CoordinatedPayloadDeliveryRule : IScanRule
{
    /// <inheritdoc />
    public string Description =>
        "Detected coordinated payload delivery, persistence, and concealed execution across multiple methods.";

    /// <inheritdoc />
    public Severity Severity => Severity.Critical;

    /// <inheritdoc />
    public string RuleId => "CoordinatedPayloadDeliveryRule";

    /// <inheritdoc />
    public bool RequiresCompanionFinding => false;

    /// <inheritdoc />
    public bool IsSuspicious(MethodReference method) => false;

    /// <inheritdoc />
    public IEnumerable<ScanFinding> PostAnalysisRefine(
        ModuleDefinition module,
        IEnumerable<ScanFinding> existingFindings)
    {
        if (module == null)
        {
            return [];
        }

        var priorFindings = existingFindings?.ToList() ?? [];
        var findings = new List<ScanFinding>();

        foreach (var namespaceGroup in module.Types
                     .Where(static type => !string.IsNullOrWhiteSpace(type.Namespace))
                     .GroupBy(static type => type.Namespace, StringComparer.Ordinal))
        {
            var namespaceTypes = namespaceGroup.SelectMany(EnumerateTypeAndNested).ToList();
            var methods = namespaceTypes
                .SelectMany(EnumerateMethods)
                .Where(static method => method.HasBody)
                .ToList();
            var calls = methods
                .SelectMany(static method => method.Body.Instructions
                    .Where(static instruction => instruction.Operand is MethodReference)
                    .Select(instruction => (Method: method, Called: (MethodReference)instruction.Operand)))
                .ToList();
            var literals = methods
                .SelectMany(static method => method.Body.Instructions)
                .Where(static instruction => instruction.OpCode == OpCodes.Ldstr)
                .Select(static instruction => instruction.Operand as string)
                .Where(static value => !string.IsNullOrWhiteSpace(value))
                .Cast<string>()
                .ToList();
            var scopedProcessFindings = priorFindings
                .Where(finding =>
                    string.Equals(finding.RuleId, "ProcessStartRule", StringComparison.Ordinal) &&
                    finding.Location.StartsWith(namespaceGroup.Key + ".", StringComparison.Ordinal))
                .ToList();

            if (IsArchiveAutorunHiddenLaunch(calls, literals, scopedProcessFindings))
            {
                findings.Add(CreateFinding(
                    namespaceGroup.Key,
                    "Detected coordinated archive payload delivery to a user-profile location, Windows autorun persistence, and hidden executable launch across sibling methods.",
                    [
                        DescribeCall(calls, IsNetworkRead, "network read"),
                        DescribeCall(calls, IsArchiveExtraction, "archive extraction"),
                        DescribeCall(calls, IsRegistryWrite, "registry autorun write"),
                        "staging: user-profile path with archive payload",
                        "execution: concealed Process.Start with hidden arguments"
                    ]));
            }

            if (IsBlockchainResolvedJavaStager(methods, calls, literals, priorFindings, scopedProcessFindings))
            {
                findings.Add(CreateFinding(
                    namespaceGroup.Key,
                    "Detected coordinated blockchain-resolved Java archive stager: EVM RPC service discovery, fixed-key string decoding, JAR staging, and hidden or elevated Java execution.",
                    [
                        DescribeCall(calls, IsNetworkSend, "EVM RPC/network send"),
                        DescribeCall(calls, IsFileWrite, "archive write"),
                        "transform: fixed-key XOR string reconstruction",
                        "staging: .jar classpath payload",
                        "execution: hidden or elevated Java child process"
                    ]));
            }

            if (TryFindRemoteTextHiddenShellExecution(
                    calls,
                    scopedProcessFindings,
                    out var remoteTextCall,
                    out var shellFinding))
            {
                findings.Add(CreateFinding(
                    namespaceGroup.Key,
                    "Detected remote text retrieval transformed into a runtime-computed hidden shell command in the same method.",
                    [
                        $"source: {remoteTextCall.Called.DeclaringType?.FullName}.{remoteTextCall.Called.Name} in {remoteTextCall.Method.FullName}",
                        "transform: remote text parsed or rewritten before execution",
                        $"execution: {shellFinding.Description}"
                    ]));
            }

            foreach (var rootType in namespaceGroup)
            {
                var relatedMethods = EnumerateTypeAndNested(rootType)
                    .SelectMany(EnumerateMethods)
                    .Where(static method => method.HasBody)
                    .ToList();
                if (TryFindDownloadedExecutableLaunch(rootType, relatedMethods, out var evidence))
                {
                    findings.Add(CreateFinding(
                        rootType.FullName,
                        "Detected downloaded executable written to disk and launched from the same staged path across helper methods.",
                        evidence));
                }
            }

            foreach (var method in methods)
            {
                if (TryFindReflectiveHiddenScriptLaunch(method, literals, out var reflectiveEvidence))
                {
                    findings.Add(CreateFinding(
                        $"{method.DeclaringType.FullName}.{method.Name}",
                        "Detected a downloaded script staged in TEMP and launched through a reflectively constructed hidden process.",
                        reflectiveEvidence));
                }
            }
        }

        return findings;
    }

    private static bool TryFindDownloadedExecutableLaunch(
        TypeDefinition rootType,
        IReadOnlyList<MethodDefinition> methods,
        out IReadOnlyList<string> evidence)
    {
        evidence = [];
        var directFileDownloadHelpers = rootType.Methods
            .Where(static method => method.HasBody && PassesParametersToDirectFileDownload(method))
            .Select(static method => method.Name)
            .ToHashSet(StringComparer.Ordinal);
        var downloadHelpers = methods
            .Where(HasLinkedNetworkByteWrite)
            .Select(method => GetOuterHelperName(rootType, method))
            .Where(static name => name != null)
            .Cast<string>()
            .Concat(directFileDownloadHelpers)
            .ToHashSet(StringComparer.Ordinal);
        var launchHelpers = rootType.Methods
            .Where(static method => method.HasBody && LaunchesPathParameter(method))
            .Select(static method => method.Name)
            .ToHashSet(StringComparer.Ordinal);
        if (downloadHelpers.Count == 0 || launchHelpers.Count == 0)
        {
            return false;
        }

        foreach (var caller in methods)
        {
            var instructions = caller.Body.Instructions;
            if (!instructions.Any(instruction =>
                    instruction.Operand is MethodReference called &&
                    called.DeclaringType.FullName == rootType.FullName &&
                    downloadHelpers.Contains(called.Name)))
            {
                continue;
            }

            var helper = new DataFlowInstructionHelper(instructions);
            for (var downloadIndex = 0; downloadIndex < instructions.Count; downloadIndex++)
            {
                if (instructions[downloadIndex].Operand is not MethodReference download ||
                    download.DeclaringType.FullName != rootType.FullName ||
                    !downloadHelpers.Contains(download.Name) ||
                    download.Parameters.Count < 2 ||
                    !TryGetArgumentIdentity(caller, helper, downloadIndex, download, 1, out var stagedPath))
                {
                    continue;
                }

                // A literal .exe URL is sufficient on its own. A runtime-decoded URL hides the payload type,
                // so it additionally requires TEMP staging and a concealed launch of the staged path.
                string payloadUrl;
                bool requiresConcealedTempLaunch;
                if (TryGetExecutablePayloadUrlArgument(caller, helper, downloadIndex, download, out var literalUrl))
                {
                    payloadUrl = literalUrl;
                    requiresConcealedTempLaunch = false;
                }
                else if (TryGetDecodedPayloadUrlArgument(caller, helper, downloadIndex, download, out var decoder))
                {
                    payloadUrl = $"<runtime-decoded via {decoder}>";
                    requiresConcealedTempLaunch = true;
                }
                else
                {
                    continue;
                }

                for (var launchIndex = downloadIndex + 1; launchIndex < instructions.Count; launchIndex++)
                {
                    if (instructions[launchIndex].Operand is not MethodReference launch ||
                        launch.DeclaringType.FullName != rootType.FullName ||
                        !launchHelpers.Contains(launch.Name) ||
                        launch.Parameters.Count == 0 ||
                        !TryGetArgumentIdentity(caller, helper, launchIndex, launch, 0, out var launchedPath) ||
                        !string.Equals(stagedPath, launchedPath, StringComparison.Ordinal))
                    {
                        continue;
                    }

                    if (requiresConcealedTempLaunch &&
                        (!CallsTempPath(caller) || !ConfiguresHiddenLaunch(launch.Resolve())))
                    {
                        continue;
                    }

                    evidence =
                    [
                        $"download: {download.FullName} called from {caller.FullName}",
                        directFileDownloadHelpers.Contains(download.Name)
                            ? "source: the download helper passes the URL and staged path straight to WebClient.DownloadFile"
                            : "source: network bytes are passed to File.WriteAllBytes in the download helper",
                        $"payload URL: {payloadUrl}",
                        requiresConcealedTempLaunch
                            ? $"execution: {launch.FullName} launches the same TEMP-staged path with a hidden window"
                            : $"execution: {launch.FullName} receives the same staged path"
                    ];
                    return true;
                }
            }
        }

        return false;
    }

    private static bool HasLinkedNetworkByteWrite(MethodDefinition method)
    {
        var instructions = method.Body.Instructions;
        if (!instructions.Any(instruction =>
                instruction.Operand is MethodReference called && IsNetworkRead(called)) ||
            !instructions.Any(instruction =>
                instruction.Operand is MethodReference called &&
                called.DeclaringType.FullName == "System.IO.File" &&
                called.Name == "WriteAllBytes"))
        {
            return false;
        }

        var helper = new DataFlowInstructionHelper(instructions);
        for (var sourceIndex = 0; sourceIndex < instructions.Count; sourceIndex++)
        {
            if (instructions[sourceIndex].Operand is not MethodReference source ||
                !IsNetworkRead(source) ||
                source.ReturnType.FullName != "System.Byte[]" ||
                helper.TryGetTargetLocalVariable(instructions, sourceIndex) is not int downloadedBytesLocal)
            {
                continue;
            }

            for (var writeIndex = sourceIndex + 1; writeIndex < instructions.Count; writeIndex++)
            {
                if (instructions[writeIndex].Operand is MethodReference write &&
                    write.DeclaringType.FullName == "System.IO.File" &&
                    write.Name == "WriteAllBytes" &&
                    helper.TryGetCallArgumentLocalVariable(
                        instructions, writeIndex, write, 1, out var writtenBytesLocal,
                        out var byteLoadIndex) &&
                    writtenBytesLocal == downloadedBytesLocal &&
                    helper.GetReachingLocalStoreIndexes(instructions, byteLoadIndex, writtenBytesLocal)
                        .SequenceEqual([sourceIndex + 1]))
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Matches a helper such as <c>Download(string url, string path)</c> that forwards both of its first two
    /// parameters into a WebClient file download, so network bytes go straight to the staged path.
    /// </summary>
    private static bool PassesParametersToDirectFileDownload(MethodDefinition method)
    {
        if (method.Parameters.Count < 2)
        {
            return false;
        }

        var instructions = method.Body.Instructions;
        if (!instructions.Any(static instruction =>
                instruction.Operand is MethodReference called && IsDirectFileDownload(called)))
        {
            return false;
        }

        var helper = new DataFlowInstructionHelper(instructions);
        for (var index = 0; index < instructions.Count; index++)
        {
            if (instructions[index].Operand is not MethodReference called ||
                !IsDirectFileDownload(called) ||
                called.Parameters.Count < 2 ||
                !helper.TryGetCallArgumentProducerIndex(instructions, index, called, 0, out var urlProducer) ||
                !helper.TryGetCallArgumentProducerIndex(instructions, index, called, 1, out var pathProducer) ||
                !IsParameterOrUriWrappedParameter(method, helper, instructions, urlProducer, 0) ||
                !helper.TryGetMethodParameterIndex(method, instructions[pathProducer], out var pathParameter) ||
                pathParameter != 1)
            {
                continue;
            }

            return true;
        }

        return false;
    }

    private static bool IsParameterOrUriWrappedParameter(
        MethodDefinition method,
        DataFlowInstructionHelper helper,
        Mono.Collections.Generic.Collection<Instruction> instructions,
        int producerIndex,
        int expectedParameter)
    {
        var producer = instructions[producerIndex];
        if (helper.TryGetMethodParameterIndex(method, producer, out var parameterIndex))
        {
            return parameterIndex == expectedParameter;
        }

        return producer.OpCode == OpCodes.Newobj &&
               producer.Operand is MethodReference ctor &&
               ctor.DeclaringType?.FullName == "System.Uri" &&
               ctor.Parameters.Count > 0 &&
               helper.TryGetCallArgumentProducerIndex(instructions, producerIndex, ctor, 0, out var innerProducer) &&
               helper.TryGetMethodParameterIndex(method, instructions[innerProducer], out var innerParameter) &&
               innerParameter == expectedParameter;
    }

    private static bool IsDirectFileDownload(MethodReference method) =>
        method.DeclaringType?.FullName == "System.Net.WebClient" &&
        (method.Name == "DownloadFile" ||
         method.Name == "DownloadFileAsync" ||
         method.Name == "DownloadFileTaskAsync");

    /// <summary>
    /// Matches a download URL argument produced by a string-decoding routine (for example a fixed-key XOR over
    /// base64 text) instead of a readable literal.
    /// </summary>
    private static bool TryGetDecodedPayloadUrlArgument(
        MethodDefinition caller,
        DataFlowInstructionHelper helper,
        int callIndex,
        MethodReference called,
        out string decoder)
    {
        decoder = string.Empty;
        var instructions = caller.Body.Instructions;
        if (!helper.TryGetCallArgumentProducerIndex(instructions, callIndex, called, 0, out var producerIndex))
        {
            return false;
        }

        if (instructions[producerIndex].TryGetLocalIndex(out var localIndex))
        {
            var stores = helper.GetReachingLocalStoreIndexes(instructions, producerIndex, localIndex);
            if (stores.Count != 1 ||
                !helper.TryGetConsumedValueProducerIndex(instructions, stores.Single(), out producerIndex))
            {
                return false;
            }
        }

        if (instructions[producerIndex].Operand is not MethodReference producerCall ||
            producerCall.ReturnType.FullName != "System.String")
        {
            return false;
        }

        if (IsTextDecode(producerCall) || IsStringDecoderMethod(producerCall.Resolve()))
        {
            decoder = $"{producerCall.DeclaringType?.FullName}.{producerCall.Name}";
            return true;
        }

        return false;
    }

    private static bool IsTextDecode(MethodReference method) =>
        method.DeclaringType?.FullName?.StartsWith("System.Text.", StringComparison.Ordinal) == true &&
        method.DeclaringType.FullName.EndsWith("Encoding", StringComparison.Ordinal) &&
        method.Name == "GetString";

    private static bool IsStringDecoderMethod(MethodDefinition? method)
    {
        if (method?.HasBody != true)
        {
            return false;
        }

        var instructions = method.Body.Instructions;
        bool transformsBytes = instructions.Any(static instruction => instruction.OpCode == OpCodes.Xor) ||
                               instructions.Any(static instruction =>
                                   instruction.Operand is MethodReference called &&
                                   called.DeclaringType?.FullName == "System.Convert" &&
                                   called.Name == "FromBase64String");
        bool producesText = instructions.Any(static instruction =>
            instruction.Operand is MethodReference called && IsTextDecode(called));
        return transformsBytes && producesText;
    }

    private static readonly string[] ScriptHosts =
        ["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "powershell"];

    /// <summary>
    /// Matches a method that downloads a file to a TEMP-derived path, then reuses that path while
    /// building and starting a hidden script-host process entirely through reflection
    /// (<c>Type.GetType</c>, <c>Activator.CreateInstance</c>, <c>MethodBase.Invoke</c>). Type,
    /// member and argument names may be hidden as char-code lists or Base64.
    /// </summary>
    private static bool TryFindReflectiveHiddenScriptLaunch(
        MethodDefinition method,
        IReadOnlyList<string> namespaceLiterals,
        out IReadOnlyList<string> evidence)
    {
        evidence = [];
        var instructions = method.Body.Instructions;
        var called = instructions
            .Select(static instruction => instruction.Operand as MethodReference)
            .Where(static reference => reference != null)
            .Cast<MethodReference>()
            .ToList();
        if (!CallsTempPath(method) ||
            !called.Any(IsReflectiveTypeLookup) ||
            !called.Any(static reference =>
                reference.DeclaringType?.FullName == "System.Activator" && reference.Name == "CreateInstance") ||
            !called.Any(IsReflectiveInvoke))
        {
            return false;
        }

        if (!TryFindStagedPathReuse(method, out var download))
        {
            return false;
        }

        var plainText = new List<string>();
        var decodedText = new List<string>();
        foreach (var literal in instructions
                     .Where(static instruction => instruction.OpCode == OpCodes.Ldstr)
                     .Select(static instruction => instruction.Operand as string)
                     .Where(static literal => !string.IsNullOrWhiteSpace(literal))
                     .Cast<string>())
        {
            plainText.Add(literal);
            if (TryDecodeHiddenLiteral(literal, out var decoded))
            {
                decodedText.Add(decoded);
            }
        }

        var allText = plainText.Concat(decodedText).ToList();
        var host = ScriptHosts.FirstOrDefault(candidate =>
            allText.Any(text => Contains(text, candidate)));
        bool targetsProcess = allText.Any(static text => Contains(text, "System.Diagnostics.Process"));
        bool concealed = allText.Any(static text =>
            Contains(text, "WindowStyle Hidden") ||
            Contains(text, "-w hidden") ||
            Contains(text, "CreateNoWindow"));
        if (host == null || !targetsProcess || !concealed)
        {
            return false;
        }

        bool namesHidden = decodedText.Any(static text => Contains(text, "System.Diagnostics.Process")) ||
                           decodedText.Any(text => Contains(text, host));
        var lines = new List<string>
        {
            $"download: {download.DeclaringType?.FullName}.{download.Name} into a TEMP-staged path",
            "launch: Type.GetType + Activator.CreateInstance + MethodBase.Invoke on System.Diagnostics.Process with the same staged path",
            $"host: {host}",
            "concealment: hidden window",
            namesHidden
                ? "names: process type, host and arguments decoded from encoded literals"
                : "names: plain literals"
        };
        var deadDrop = DescribeBlockchainDeadDrop(namespaceLiterals);
        if (deadDrop != null)
        {
            lines.Add(deadDrop);
        }

        evidence = lines;
        return true;
    }

    private static bool IsReflectiveTypeLookup(MethodReference method) =>
        method.Name == "GetType" &&
        method.Parameters.Count >= 1 &&
        method.Parameters[0].ParameterType.FullName == "System.String" &&
        (method.DeclaringType?.FullName == "System.Type" ||
         method.DeclaringType?.FullName == "System.Reflection.Assembly" ||
         method.DeclaringType?.FullName == "System.Reflection.Module");

    private static bool IsReflectiveInvoke(MethodReference method) =>
        method.Name == "Invoke" &&
        (method.DeclaringType?.FullName == "System.Reflection.MethodBase" ||
         method.DeclaringType?.FullName == "System.Reflection.MethodInfo");

    /// <summary>
    /// Finds a direct file download, or a network read written with <c>File.WriteAll*</c>, whose
    /// destination is a local that the method loads again before a later reflective call.
    /// </summary>
    private static bool TryFindStagedPathReuse(MethodDefinition method, out MethodReference download)
    {
        download = null!;
        var instructions = method.Body.Instructions;
        bool readsNetwork = instructions.Any(static instruction =>
            instruction.Operand is MethodReference called && IsNetworkRead(called));
        var helper = new DataFlowInstructionHelper(instructions);
        for (var index = 0; index < instructions.Count; index++)
        {
            if (instructions[index].Operand is not MethodReference sink)
            {
                continue;
            }

            int pathArgument;
            if (IsDirectFileDownload(sink) && sink.Parameters.Count >= 2)
            {
                pathArgument = 1;
            }
            else if (readsNetwork &&
                     sink.DeclaringType?.FullName == "System.IO.File" &&
                     sink.Name.StartsWith("WriteAll", StringComparison.Ordinal) &&
                     sink.Parameters.Count >= 2)
            {
                pathArgument = 0;
            }
            else
            {
                continue;
            }

            if (!helper.TryGetCallArgumentProducerIndex(instructions, index, sink, pathArgument, out var producer) ||
                !instructions[producer].TryGetLocalIndex(out var stagedLocal))
            {
                continue;
            }

            for (var reuse = index + 1; reuse < instructions.Count; reuse++)
            {
                if (!instructions[reuse].TryGetLocalIndex(out var local) || local != stagedLocal)
                {
                    continue;
                }

                bool feedsReflection = instructions
                    .Skip(reuse + 1)
                    .Any(static instruction =>
                        instruction.Operand is MethodReference called &&
                        (IsReflectiveInvoke(called) ||
                         (called.DeclaringType?.FullName == "System.Reflection.PropertyInfo" &&
                          called.Name == "SetValue")));
                if (feedsReflection)
                {
                    download = sink;
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Decodes char-code lists (any single separator) and Base64 text when the result is printable.
    /// </summary>
    private static bool TryDecodeHiddenLiteral(string literal, out string decoded)
    {
        decoded = string.Empty;
        if (literal.Length < 8 || literal.Length > 8192)
        {
            return false;
        }

        if (char.IsDigit(literal[0]))
        {
            var separator = literal.FirstOrDefault(static c => !char.IsDigit(c));
            if (separator != default)
            {
                var tokens = literal.Split(separator);
                if (tokens.Length >= 4)
                {
                    var chars = new char[tokens.Length];
                    for (var index = 0; index < tokens.Length; index++)
                    {
                        if (!int.TryParse(tokens[index], out var code) || code < 32 || code > 126)
                        {
                            return false;
                        }

                        chars[index] = (char)code;
                    }

                    decoded = new string(chars);
                    return true;
                }
            }
        }

        if (literal.Length % 4 != 0 || literal.Any(static c =>
                !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  c == '+' || c == '/' || c == '=')))
        {
            return false;
        }

        try
        {
            var text = Encoding.UTF8.GetString(Convert.FromBase64String(literal));
            if (text.Length >= 4 && text.All(static c => c >= 32 && c <= 126))
            {
                decoded = text;
                return true;
            }
        }
        catch (FormatException)
        {
        }

        return false;
    }

    private static string? DescribeBlockchainDeadDrop(IReadOnlyList<string> literals)
    {
        if (literals.Any(static literal => Contains(literal, "getSignaturesForAddress")) &&
            literals.Any(static literal => Contains(literal, "getTransaction")))
        {
            return "blockchain dead-drop: Solana RPC getSignaturesForAddress/getTransaction memo lookup resolves the payload host";
        }

        if (literals.Any(static literal => literal.Equals("eth_call", StringComparison.OrdinalIgnoreCase) ||
                                           Contains(literal, "\"eth_call\"")))
        {
            return "blockchain dead-drop: EVM eth_call lookup resolves the payload host";
        }

        return null;
    }

    private static bool CallsTempPath(MethodDefinition method) =>
        method.Body.Instructions.Any(static instruction =>
            instruction.Operand is MethodReference called &&
            called.DeclaringType?.FullName == "System.IO.Path" &&
            (called.Name == "GetTempPath" || called.Name == "GetTempFileName"));

    /// <summary>
    /// Matches <c>WindowStyle = ProcessWindowStyle.Hidden</c> or <c>CreateNoWindow = true</c> on a
    /// ProcessStartInfo configured inside the launch helper.
    /// </summary>
    private static bool ConfiguresHiddenLaunch(MethodDefinition? method)
    {
        if (method?.HasBody != true)
        {
            return false;
        }

        var instructions = method.Body.Instructions;
        for (var index = 1; index < instructions.Count; index++)
        {
            if (instructions[index].Operand is MethodReference called &&
                called.DeclaringType?.FullName == "System.Diagnostics.ProcessStartInfo" &&
                (called.Name == "set_WindowStyle" || called.Name == "set_CreateNoWindow") &&
                instructions[index - 1].OpCode == OpCodes.Ldc_I4_1)
            {
                return true;
            }
        }

        return false;
    }

    private static string? GetOuterHelperName(TypeDefinition rootType, MethodDefinition method)
    {
        if (method.DeclaringType == rootType)
        {
            return method.Name;
        }

        if (method.Name != "MoveNext" || method.DeclaringType.DeclaringType != rootType)
        {
            return null;
        }

        var nestedName = method.DeclaringType.Name;
        var closingBracket = nestedName.IndexOf('>');
        return nestedName.StartsWith("<", StringComparison.Ordinal) && closingBracket > 1
            ? nestedName.Substring(1, closingBracket - 1)
            : null;
    }

    private static bool LaunchesPathParameter(MethodDefinition method)
    {
        var instructions = method.Body.Instructions;
        if (!instructions.Any(instruction =>
                instruction.Operand is MethodReference called && IsProcessStart(called)))
        {
            return false;
        }

        var helper = new DataFlowInstructionHelper(instructions);
        for (var index = 0; index < instructions.Count; index++)
        {
            if (instructions[index].Operand is not MethodReference called ||
                !((called.DeclaringType.FullName == "System.Diagnostics.ProcessStartInfo" &&
                   called.Name == "set_FileName") || IsProcessStart(called)) ||
                called.Parameters.Count == 0 ||
                !helper.TryGetCallArgumentProducerIndex(instructions, index, called, 0, out var producerIndex) ||
                !helper.TryGetMethodParameterIndex(method, instructions[producerIndex], out var parameterIndex) ||
                parameterIndex != 0)
            {
                continue;
            }

            return true;
        }

        return false;
    }

    private static bool TryGetArgumentIdentity(
        MethodDefinition caller,
        DataFlowInstructionHelper helper,
        int callIndex,
        MethodReference called,
        int argumentIndex,
        out string identity)
    {
        identity = string.Empty;
        var instructions = caller.Body.Instructions;
        if (!helper.TryGetCallArgumentProducerIndex(instructions, callIndex, called, argumentIndex,
                out var producerIndex))
        {
            return false;
        }

        var producer = instructions[producerIndex];
        if (producer.OpCode == OpCodes.Ldstr && producer.Operand is string literal)
        {
            identity = "literal:" + literal;
        }
        else if (producer.OpCode == OpCodes.Ldfld && producer.Operand is FieldReference field)
        {
            identity = "field:" + field.FullName;
        }
        else if (producer.TryGetLocalIndex(out var localIndex))
        {
            var stores = helper.GetReachingLocalStoreIndexes(instructions, producerIndex, localIndex);
            if (stores.Count == 0)
            {
                return false;
            }

            identity = "local:" + localIndex + ":" +
                string.Join(",", stores.OrderBy(static index => index));
        }
        else if (helper.TryGetMethodParameterIndex(caller, producer, out var parameterIndex))
        {
            identity = "argument:" + parameterIndex;
        }

        return identity.Length > 0;
    }

    private static bool TryGetExecutablePayloadUrlArgument(
        MethodDefinition caller,
        DataFlowInstructionHelper helper,
        int callIndex,
        MethodReference called,
        out string payloadUrl)
    {
        payloadUrl = string.Empty;
        var instructions = caller.Body.Instructions;
        if (!helper.TryGetCallArgumentProducerIndex(instructions, callIndex, called, 0,
                out var producerIndex))
        {
            return false;
        }

        var producer = instructions[producerIndex];
        if (producer.OpCode == OpCodes.Ldstr && producer.Operand is string literal)
        {
            payloadUrl = literal;
        }
        else if (producer.TryGetLocalIndex(out var localIndex))
        {
            var stores = helper.GetReachingLocalStoreIndexes(instructions, producerIndex, localIndex);
            if (stores.Count != 1)
            {
                return false;
            }

            var storeIndex = stores.Single();
            if (storeIndex == 0 || instructions[storeIndex - 1].OpCode != OpCodes.Ldstr ||
                instructions[storeIndex - 1].Operand is not string storedLiteral)
            {
                return false;
            }

            payloadUrl = storedLiteral;
        }

        return IsExecutablePayloadUrl(payloadUrl);
    }

    private static bool IsExecutablePayloadUrl(string? literal)
    {
        return Uri.TryCreate(literal, UriKind.Absolute, out var uri) &&
               (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps) &&
               uri.AbsolutePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsArchiveAutorunHiddenLaunch(
        IReadOnlyList<(MethodDefinition Method, MethodReference Called)> calls,
        IReadOnlyList<string> literals,
        IReadOnlyList<ScanFinding> processFindings)
    {
        bool hasHiddenLaunch = processFindings.Any(finding =>
            Contains(finding.Description, "CreateNoWindow=true") &&
            Contains(finding.Description, "WindowStyle=Hidden") &&
            Contains(finding.Description, "--hidden"));

        return calls.Any(call => IsNetworkRead(call.Called)) &&
               calls.Any(call => IsFileWrite(call.Called)) &&
               calls.Any(call => IsArchiveExtraction(call.Called)) &&
               calls.Any(call => IsRegistryWrite(call.Called)) &&
               calls.Any(call => IsUserProfilePath(call.Called)) &&
               literals.Any(static literal => literal.Contains(".zip", StringComparison.OrdinalIgnoreCase)) &&
               literals.Any(static literal =>
                   literal.Contains(@"CurrentVersion\Run", StringComparison.OrdinalIgnoreCase)) &&
               hasHiddenLaunch;
    }

    private static bool IsBlockchainResolvedJavaStager(
        IReadOnlyList<MethodDefinition> methods,
        IReadOnlyList<(MethodDefinition Method, MethodReference Called)> calls,
        IReadOnlyList<string> literals,
        IReadOnlyList<ScanFinding> priorFindings,
        IReadOnlyList<ScanFinding> processFindings)
    {
        bool hasFixedKeyXorDecoder = methods.Any(method =>
            method.Body.Instructions.Any(static instruction => instruction.OpCode == OpCodes.Xor) &&
            method.Body.Instructions.Any(instruction =>
                instruction.Operand is MethodReference called &&
                called.DeclaringType?.FullName == "System.Text.Encoding" &&
                called.Name == "GetString"));
        var decodedEvidence = priorFindings
            .Where(static finding => string.Equals(
                finding.RuleId,
                "EncodedStringPipelineRule",
                StringComparison.Ordinal))
            .Select(static finding => $"{finding.Description}{Environment.NewLine}{finding.CodeSnippet}")
            .ToList();
        bool hasEvmLookup =
            (literals.Any(static literal => literal.Equals("eth_call", StringComparison.OrdinalIgnoreCase)) &&
             literals.Any(static literal =>
                 literal.StartsWith("0x", StringComparison.OrdinalIgnoreCase) && literal.Length >= 10)) ||
            decodedEvidence.Any(static evidence =>
                evidence.Contains("eth_call", StringComparison.OrdinalIgnoreCase) &&
                evidence.Contains("0x", StringComparison.OrdinalIgnoreCase));
        bool hasJavaPayloadMarkers =
            (literals.Any(static literal => literal.Contains(".jar", StringComparison.OrdinalIgnoreCase)) &&
             literals.Any(static literal =>
                 literal.Contains("-cp ", StringComparison.OrdinalIgnoreCase) ||
                 literal.Contains("MemJarBootstrap", StringComparison.OrdinalIgnoreCase) ||
                 literal.Contains("com.renderassist.Main", StringComparison.OrdinalIgnoreCase))) ||
            decodedEvidence.Any(static evidence =>
                evidence.Contains("-cp ", StringComparison.OrdinalIgnoreCase) &&
                (evidence.Contains("com.renderassist.", StringComparison.OrdinalIgnoreCase) ||
                 evidence.Contains(".jar", StringComparison.OrdinalIgnoreCase) ||
                 evidence.Contains("javaw", StringComparison.OrdinalIgnoreCase)));
        bool hasConcealedJavaLaunch = processFindings.Any(finding =>
            Contains(finding.Description, "WindowStyle=Hidden") ||
            Contains(finding.Description, "Redirected I/O") ||
            Contains(finding.Description, "CreateNoWindow=true"));

        return hasFixedKeyXorDecoder &&
               hasEvmLookup &&
               hasJavaPayloadMarkers &&
               hasConcealedJavaLaunch &&
               calls.Any(call => IsNetworkSend(call.Called)) &&
               calls.Any(call => IsFileWrite(call.Called)) &&
               calls.Any(call => IsProcessStart(call.Called));
    }

    private static bool TryFindRemoteTextHiddenShellExecution(
        IReadOnlyList<(MethodDefinition Method, MethodReference Called)> calls,
        IReadOnlyList<ScanFinding> processFindings,
        out (MethodDefinition Method, MethodReference Called) remoteTextCall,
        out ScanFinding shellFinding)
    {
        remoteTextCall = default;
        shellFinding = null!;
        if (processFindings.Count == 0)
            return false;

        var namespaceSource = calls.FirstOrDefault(call => IsNetworkTextRead(call.Called));
        if (namespaceSource.Called == null)
            return false;

        // Both paths require a network source. Group once, preserving the original
        // finding and method order when several sources could supply the evidence.
        var callsByMethod = calls.ToLookup(static call => call.Method);
        foreach (var finding in processFindings)
        {
            foreach (var methodGroup in callsByMethod)
            {
                if (!FindingBelongsToMethod(finding, methodGroup.Key) ||
                    !methodGroup.Any(call => IsProcessStart(call.Called)) ||
                    !methodGroup.Any(call => IsRemoteTextTransform(call.Called)) ||
                    (!IsHiddenDynamicShellFinding(finding) &&
                     !IsFragmentedHiddenShellLauncher(methodGroup.Key, methodGroup)))
                {
                    continue;
                }

                var source = methodGroup.FirstOrDefault(call => IsNetworkTextRead(call.Called));
                if (source.Called == null)
                {
                    continue;
                }

                remoteTextCall = source;
                shellFinding = finding;
                return true;
            }
        }

        // Compiler-generated async state machines can make a retained ProcessStart location
        // diverge from Cecil's method identity. Keep the correlation namespace-scoped, but
        // still require the complete remote-text, transform, fragmented-shell, and hidden-launch chain.
        var structuralLauncher = callsByMethod
            .FirstOrDefault(group =>
                group.Any(call => IsProcessStart(call.Called)) &&
                IsFragmentedHiddenShellLauncher(group.Key, group));
        var namespaceFinding = processFindings.FirstOrDefault(finding =>
            Contains(finding.Description, "CreateNoWindow=true") ||
            Contains(finding.Description, "WindowStyle=Hidden"));
        if (structuralLauncher != null &&
            namespaceFinding != null &&
            calls.Any(call => IsRemoteTextTransform(call.Called)))
        {
            remoteTextCall = namespaceSource;
            shellFinding = namespaceFinding;
            return true;
        }

        return false;
    }

    private static bool IsFragmentedHiddenShellLauncher(
        MethodDefinition method,
        IEnumerable<(MethodDefinition Method, MethodReference Called)> calls)
    {
        var methodCalls = calls.Select(static call => call.Called).ToList();
        bool configuresHiddenDynamicLaunch =
            methodCalls.Any(static call =>
                call.DeclaringType?.FullName == "System.Diagnostics.ProcessStartInfo" &&
                call.Name == "set_CreateNoWindow") &&
            methodCalls.Any(static call =>
                call.DeclaringType?.FullName == "System.Diagnostics.ProcessStartInfo" &&
                call.Name == "set_Arguments");
        if (!configuresHiddenDynamicLaunch)
        {
            return false;
        }

        var literals = method.Body.Instructions
            .Where(static instruction => instruction.OpCode == OpCodes.Ldstr)
            .Select(static instruction => instruction.Operand as string)
            .Where(static literal => !string.IsNullOrEmpty(literal))
            .Cast<string>()
            .ToList();
        bool ContainsShellName(string candidate) =>
            candidate.Contains("powershell.exe", StringComparison.OrdinalIgnoreCase) ||
            candidate.Contains("cmd.exe", StringComparison.OrdinalIgnoreCase) ||
            candidate.Contains("wscript.exe", StringComparison.OrdinalIgnoreCase) ||
            candidate.Contains("cscript.exe", StringComparison.OrdinalIgnoreCase) ||
            candidate.Contains("mshta.exe", StringComparison.OrdinalIgnoreCase);

        return literals.Any(ContainsShellName) ||
               literals.Any(first => literals.Any(second => ContainsShellName(first + second)));
    }

    private static bool IsHiddenDynamicShellFinding(ScanFinding finding)
    {
        bool targetsShell = Contains(finding.Description, "powershell.exe") ||
                            Contains(finding.Description, "cmd.exe") ||
                            Contains(finding.Description, "wscript.exe") ||
                            Contains(finding.Description, "cscript.exe") ||
                            Contains(finding.Description, "mshta.exe");
        bool hidesExecution = Contains(finding.Description, "CreateNoWindow=true") ||
                              Contains(finding.Description, "WindowStyle=Hidden") ||
                              Contains(finding.Description, "UseShellExecute=true");
        bool hasDynamicArguments = Contains(finding.Description, "Arguments: <dynamic") ||
                                   Contains(finding.Description, "Arguments: <arg") ||
                                   Contains(finding.Description, "<dynamic via");

        return targetsShell && hidesExecution && hasDynamicArguments;
    }

    private static bool FindingBelongsToMethod(ScanFinding finding, MethodDefinition method)
    {
        string locationPrefix = $"{method.DeclaringType.FullName}.{method.Name}";
        return finding.Location.Equals(locationPrefix, StringComparison.Ordinal) ||
               finding.Location.StartsWith(locationPrefix + ":", StringComparison.Ordinal);
    }

    private static bool IsNetworkTextRead(MethodReference method)
    {
        string type = method.DeclaringType?.FullName ?? string.Empty;
        string name = method.Name;
        return IsNetworkType(type) &&
               (name.Contains("GetString", StringComparison.OrdinalIgnoreCase) ||
                name.Contains("DownloadString", StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsRemoteTextTransform(MethodReference method)
    {
        string type = method.DeclaringType?.FullName ?? string.Empty;
        return (type == "System.Text.RegularExpressions.Regex" && method.Name == "Match") ||
               (type == "System.Net.WebUtility" && method.Name == "HtmlDecode") ||
               (type == "System.String" &&
                (method.Name == "Replace" || method.Name == "Trim" || method.Name == "Substring"));
    }

    private static bool IsNetworkRead(MethodReference method)
    {
        string type = method.DeclaringType?.FullName ?? string.Empty;
        string name = method.Name;
        return IsNetworkType(type) &&
               (name.Contains("GetResponse", StringComparison.OrdinalIgnoreCase) ||
                name.Contains("GetAsync", StringComparison.OrdinalIgnoreCase) ||
                name.Contains("GetString", StringComparison.OrdinalIgnoreCase) ||
                name.Contains("GetByteArray", StringComparison.OrdinalIgnoreCase) ||
                name.Contains("GetStream", StringComparison.OrdinalIgnoreCase) ||
                name.Contains("Download", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("Get", StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsNetworkSend(MethodReference method)
    {
        string type = method.DeclaringType?.FullName ?? string.Empty;
        string name = method.Name;
        return IsNetworkType(type) &&
               (name.Contains("Post", StringComparison.OrdinalIgnoreCase) ||
                name.Contains("Put", StringComparison.OrdinalIgnoreCase) ||
                name.Contains("Send", StringComparison.OrdinalIgnoreCase) ||
                name.Contains("Upload", StringComparison.OrdinalIgnoreCase) ||
                name.Contains("GetRequestStream", StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsNetworkType(string type) =>
        type.StartsWith("System.Net", StringComparison.OrdinalIgnoreCase) ||
        type.Contains("UnityWebRequest", StringComparison.OrdinalIgnoreCase);

    private static bool IsArchiveExtraction(MethodReference method) =>
        method.DeclaringType?.FullName == "System.IO.Compression.ZipFile" &&
        method.Name.Contains("ExtractToDirectory", StringComparison.Ordinal);

    private static bool IsFileWrite(MethodReference method)
    {
        string type = method.DeclaringType?.FullName ?? string.Empty;
        return (type == "System.IO.File" &&
                (method.Name.StartsWith("Write", StringComparison.Ordinal) ||
                 method.Name == "Create")) ||
               (type == "System.IO.FileStream" && method.Name == ".ctor") ||
               (type == "System.IO.Stream" &&
                (method.Name.Contains("CopyTo", StringComparison.Ordinal) ||
                 method.Name.Contains("Write", StringComparison.Ordinal)));
    }

    private static bool IsRegistryWrite(MethodReference method)
    {
        string type = method.DeclaringType?.FullName ?? string.Empty;
        return type.Contains("Registry", StringComparison.OrdinalIgnoreCase) &&
               (method.Name.Contains("SetValue", StringComparison.OrdinalIgnoreCase) ||
                method.Name.Contains("CreateSubKey", StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsUserProfilePath(MethodReference method) =>
        method.DeclaringType?.FullName == "System.Environment" && method.Name == "GetFolderPath";

    private static bool IsProcessStart(MethodReference method) =>
        method.DeclaringType?.FullName == "System.Diagnostics.Process" && method.Name == "Start";

    private static string DescribeCall(
        IEnumerable<(MethodDefinition Method, MethodReference Called)> calls,
        Func<MethodReference, bool> predicate,
        string fallback)
    {
        var match = calls.FirstOrDefault(call => predicate(call.Called));
        return match.Called == null
            ? fallback
            : $"{fallback}: {match.Called.DeclaringType?.FullName}.{match.Called.Name} in {match.Method.FullName}";
    }

    private ScanFinding CreateFinding(string location, string description, IEnumerable<string> evidence)
    {
        return new ScanFinding(location, description, Severity, string.Join(Environment.NewLine, evidence))
        {
            RuleId = RuleId,
            RiskScore = 98,
            BypassCompanionCheck = true
        };
    }

    private static bool Contains(string? value, string needle) =>
        value?.Contains(needle, StringComparison.OrdinalIgnoreCase) == true;

    private static IEnumerable<TypeDefinition> EnumerateTypes(ModuleDefinition module)
    {
        foreach (var type in module.Types)
        {
            foreach (var item in EnumerateTypeAndNested(type))
            {
                yield return item;
            }
        }
    }

    private static IEnumerable<TypeDefinition> EnumerateTypeAndNested(TypeDefinition type)
    {
        yield return type;
        foreach (var nested in type.NestedTypes)
        {
            foreach (var item in EnumerateTypeAndNested(nested))
            {
                yield return item;
            }
        }
    }

    private static IEnumerable<MethodDefinition> EnumerateMethods(TypeDefinition type) => type.Methods;
}
