using System.Text;
using System.Text.RegularExpressions;
using MLVScan.Models;
using MLVScan.Models.Dto;
using MLVScan.Services.Helpers;
using Mono.Cecil;

namespace MLVScan.Services.MachineLearning
{
    /// <summary>
    /// Computes the versioned numeric feature vector consumed by MLVScan's ML research pipeline.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The input bytes are parsed as metadata only (Mono.Cecil in memory, no symbols, no assembly
    /// resolution). Nothing is loaded into the runtime or executed. Feature names are fixed
    /// categories; no names, hashes, paths, URLs or raw strings are emitted.
    /// </para>
    /// <para>
    /// Groups: <c>managed</c>/<c>size</c>/<c>cap:</c>/<c>struct:</c>/<c>str:</c>/<c>res:</c> port the
    /// research pipeline's <c>static-surface-v1</c>; <c>lit:</c> adds literal string shapes;
    /// <c>rsrc:</c>/<c>nested:</c> inspect embedded resources recursively; <c>dec:</c> measures strings
    /// recovered from runtime construction; <c>cg:</c>/<c>il:</c> describe call-graph reachability and
    /// opcode mix; <c>df:</c> summarizes Core data-flow chains and is the only group derived from
    /// scanner findings. <c>err:</c> flags a group that failed.
    /// </para>
    /// </remarks>
    public static class MlFeatureExtractor
    {
        /// <summary>The feature contract version. Bump on any change to names or semantics.</summary>
        public const string FeatureVersion = "core-static-v2";

        private const int MaxNestedDepth = 2;
        private const int MaxResourceBytes = 32 * 1024 * 1024;
        private const int MaxTextResourceBytes = 4 * 1024 * 1024;
        private const int MaxNestedAssemblies = 64;

        private static readonly Regex BatchMarker = new(
            @"^\s*(@?echo\s+off|setlocal|endlocal|set\s+(/[ap]\s+)?[""A-Za-z_]|goto\s|call\s+:|:[A-Za-z_][\w]*\s*$|" +
            @"if\s+(not\s+)?(exist|defined|errorlevel)|for\s+/[fdlr]\s)|%~[dpnx]+0",
            RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.CultureInvariant);

        private static readonly Regex PowerShellMarker = new(
            @"\$env:|\bInvoke-[A-Z]|\bStart-Process\b|\bNew-Object\b|\bIEX\b|-ExecutionPolicy|\[System\.|" +
            @"\bAdd-Type\b|\bGet-[A-Z][a-z]+|\$[A-Za-z_][\w]*\s*=",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        /// <summary>
        /// Extracts the feature vector from raw assembly bytes and, optionally, Core findings.
        /// </summary>
        /// <param name="assemblyBytes">The scanned file's bytes.</param>
        /// <param name="findings">Findings from the same scan; enables the <c>df:</c> group when supplied.</param>
        /// <returns>The versioned feature vector with keys in ordinal order.</returns>
        public static MlFeaturesDto Extract(byte[] assemblyBytes, IReadOnlyCollection<ScanFinding>? findings = null)
        {
            var features = new Dictionary<string, double>(StringComparer.Ordinal)
            {
                ["managed"] = 0,
                ["size:log"] = MlFeatureCatalog.Log(assemblyBytes?.Length ?? 0),
            };

            if (assemblyBytes != null && TryReadModule(assemblyBytes, out var assembly))
            {
                using (assembly)
                {
                    var module = assembly!.MainModule;
                    features["managed"] = 1;
                    var userStrings = new List<string>();
                    Run(features, "surface", () => userStrings = AddSurface(module, assemblyBytes, features, "", 0));
                    Run(features, "literals", () => AddStringShape(userStrings, features, "lit:"));
                    Run(features, "resources", () => AddResources(module, features));
                    Run(features, "decoded", () => AddDecoded(module, userStrings, features));
                    Run(features, "callgraph", () => CallGraphFeatureAnalyzer.Analyze(module, features));
                }
            }
            else
            {
                features["metadata_unavailable"] = 1;
            }

            if (findings != null)
            {
                Run(features, "dataflow", () => AddDataFlow(findings, features));
            }

            return new MlFeaturesDto
            {
                Version = FeatureVersion,
                Features = features.OrderBy(static pair => pair.Key, StringComparer.Ordinal)
                    .ToDictionary(static pair => pair.Key, static pair => pair.Value, StringComparer.Ordinal)
            };
        }

        /// <summary>Formats a member reference as <c>Namespace.Type::Member</c>, matching the research catalog.</summary>
        internal static string FormatApi(MemberReference member)
        {
            var declaring = member.DeclaringType;
            if (declaring is GenericInstanceType instance)
            {
                declaring = instance.ElementType;
            }

            return declaring == null ? "::" + member.Name : $"{declaring.Namespace}.{declaring.Name}::{member.Name}";
        }

        /// <summary>
        /// MemberRef rows formatted exactly like the research helper: TypeRef parents give
        /// <c>Namespace.Name::Member</c>; TypeSpec and other parents give <c>::Member</c>.
        /// </summary>
        private static string FormatMemberRef(MemberReference member)
        {
            var declaring = member.DeclaringType;
            return declaring != null && declaring is not TypeSpecification && declaring is not TypeDefinition
                ? $"{declaring.Namespace}.{declaring.Name}::{member.Name}"
                : "::" + member.Name;
        }

        private static bool TryReadModule(byte[] bytes, out AssemblyDefinition? assembly)
        {
            assembly = null;
            try
            {
                assembly = AssemblyDefinition.ReadAssembly(new MemoryStream(bytes, writable: false), new ReaderParameters
                {
                    ReadSymbols = false,
                    ReadWrite = false,
                    InMemory = true,
                    AssemblyResolver = NonResolvingAssemblyResolver.Instance,
                });
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        private static void Run(IDictionary<string, double> features, string group, Action action)
        {
            try
            {
                action();
            }
            catch (Exception)
            {
                features[$"err:{group}"] = 1;
            }
        }

        /// <summary>Port of static-surface-v1 (capabilities, structure, string shape, resource counts).</summary>
        private static List<string> AddSurface(ModuleDefinition module, byte[] bytes, IDictionary<string, double> features,
            string prefix, int depth)
        {
            var members = module.GetMemberReferences().Select(FormatMemberRef).ToList();
            var hits = MlFeatureCatalog.Capabilities.ToDictionary(static c => c.Name, static _ => 0, StringComparer.Ordinal);
            foreach (string member in members)
            {
                foreach (var (name, pattern) in MlFeatureCatalog.Capabilities)
                {
                    if (pattern.IsMatch(member))
                    {
                        hits[name]++;
                    }
                }
            }

            foreach (var (name, _) in MlFeatureCatalog.Capabilities)
            {
                features[$"{prefix}cap:{name}"] = hits[name] > 0 ? 1 : 0;
                features[$"{prefix}cap:{name}:log"] = MlFeatureCatalog.Log(hits[name]);
            }

            features[$"{prefix}cap:families"] = hits.Values.Count(static count => count > 0);
            features[$"{prefix}cap:sensitive_ratio"] = (double)hits.Values.Sum() / Math.Max(1, members.Count);

            if (!MetadataUserStringReader.TryReadUserStrings(bytes, out var strings))
            {
                features[$"{prefix}err:user_strings"] = 1;
            }

            var longStrings = strings.Where(static s => MlFeatureCatalog.CodePointLength(s) >= 40).ToList();
            features[$"{prefix}struct:types:log"] = MlFeatureCatalog.Log(TypeCollectionHelper.GetAllTypes(module).Count());
            features[$"{prefix}struct:member_refs:log"] = MlFeatureCatalog.Log(members.Count);
            features[$"{prefix}struct:user_strings:log"] = MlFeatureCatalog.Log(strings.Count);
            features[$"{prefix}str:url:log"] = MlFeatureCatalog.Log(strings.Count(MlFeatureCatalog.Url.IsMatch));
            features[$"{prefix}str:base64_like:log"] = MlFeatureCatalog.Log(longStrings.Count(MlFeatureCatalog.Base64.IsMatch));
            features[$"{prefix}str:hex_like:log"] = MlFeatureCatalog.Log(longStrings.Count(MlFeatureCatalog.Hex.IsMatch));
            features[$"{prefix}str:shell_token:log"] = MlFeatureCatalog.Log(strings.Count(MlFeatureCatalog.ShellToken.IsMatch));
            features[$"{prefix}str:high_entropy:log"] =
                MlFeatureCatalog.Log(longStrings.Count(static s => MlFeatureCatalog.Entropy(s) > 4.5));
            features[$"{prefix}str:max_length:log"] =
                MlFeatureCatalog.Log(strings.Select(MlFeatureCatalog.CodePointLength).DefaultIfEmpty(0).Max());

            if (depth == 0)
            {
                var sizes = new List<long>();
                int external = 0;
                int embeddedPe = 0;
                long embeddedPeBytes = 0;
                foreach (var resource in module.Resources)
                {
                    if (resource is not EmbeddedResource embedded)
                    {
                        external++;
                        sizes.Add(0);
                        continue;
                    }

                    byte[] data = ReadResource(embedded);
                    sizes.Add(data.Length);
                    if (data.Length > 2 && data[0] == (byte)'M' && data[1] == (byte)'Z')
                    {
                        embeddedPe++;
                        embeddedPeBytes += data.Length;
                    }
                }

                features["res:count:log"] = MlFeatureCatalog.Log(sizes.Count);
                features["res:bytes:log"] = MlFeatureCatalog.Log(sizes.Sum());
                features["res:max_bytes:log"] = MlFeatureCatalog.Log(sizes.DefaultIfEmpty(0).Max());
                features["res:external"] = external;
                features["res:embedded_pe"] = embeddedPe;
                features["res:embedded_pe_bytes:log"] = MlFeatureCatalog.Log(embeddedPeBytes);
                features["res:size_to_file_ratio"] = (double)sizes.Sum() / Math.Max(1, bytes.Length);
            }

            return strings;
        }

        private static void AddStringShape(IEnumerable<string> strings, IDictionary<string, double> features, string prefix)
        {
            var list = strings as IList<string> ?? strings.ToList();
            features[$"{prefix}url:log"] = MlFeatureCatalog.Log(list.Count(MlFeatureCatalog.Url.IsMatch));
            features[$"{prefix}shell_token:log"] = MlFeatureCatalog.Log(list.Count(MlFeatureCatalog.ShellToken.IsMatch));
            features[$"{prefix}exe_ext:log"] = MlFeatureCatalog.Log(list.Count(MlFeatureCatalog.ExecutableExtension.IsMatch));
            features[$"{prefix}staging:log"] = MlFeatureCatalog.Log(list.Count(MlFeatureCatalog.StagingLocation.IsMatch));
            features[$"{prefix}process_name:log"] = MlFeatureCatalog.Log(list.Count(MlFeatureCatalog.ProcessName.IsMatch));
            features[$"{prefix}sensitive_api:log"] = MlFeatureCatalog.Log(list.Count(MlFeatureCatalog.SensitiveApiName.IsMatch));
        }

        private static void AddDecoded(ModuleDefinition module, IReadOnlyList<string> userStrings,
            IDictionary<string, double> features)
        {
            var decoded = DecodedStringCollector.Collect(module, userStrings);
            var all = decoded.All().ToList();
            features["dec:count:log"] = MlFeatureCatalog.Log(all.Count);
            foreach (string source in DecodedStringCollector.Sources)
            {
                features[$"dec:source:{source}:log"] = MlFeatureCatalog.Log(decoded.BySource[source].Count);
            }

            AddStringShape(all, features, "dec:");
            features["dec:max_length:log"] = MlFeatureCatalog.Log(all.Select(MlFeatureCatalog.CodePointLength).DefaultIfEmpty(0).Max());
            features["dec:budget_exhausted"] = decoded.BudgetExhausted ? 1 : 0;
        }

        private static void AddResources(ModuleDefinition module, IDictionary<string, double> features)
        {
            var nested = new NestedSummary();
            var resources = new ResourceSummary();
            int disguisedPe = 0;
            foreach (var resource in module.Resources.OfType<EmbeddedResource>())
            {
                byte[] data = ReadResource(resource);
                if (IsDisguisedPe(resource.Name, data))
                {
                    disguisedPe++;
                }

                AnalyzeResource(data, resources, nested, depth: 1);
            }

            // Structural mismatch only: the resource name's extension claims media/text but the bytes are a PE.
            features["rsrc:pe_disguised"] = disguisedPe > 0 ? 1 : 0;

            features["rsrc:text"] = resources.Text;
            features["rsrc:script_like"] = resources.ScriptLike;
            features["rsrc:batch_markers:log"] = MlFeatureCatalog.Log(resources.BatchMarkers);
            features["rsrc:powershell_markers:log"] = MlFeatureCatalog.Log(resources.PowerShellMarkers);
            features["rsrc:substring_expansions:log"] = MlFeatureCatalog.Log(resources.SubstringExpansions);
            features["rsrc:substring_expansion_density"] = resources.MaxExpansionDensity;
            features["rsrc:shell_token:log"] = MlFeatureCatalog.Log(resources.ShellTokens);
            features["rsrc:url:log"] = MlFeatureCatalog.Log(resources.Urls);
            features["rsrc:expanded:shell_token:log"] = MlFeatureCatalog.Log(resources.ExpandedShellTokens);
            features["rsrc:expanded:url:log"] = MlFeatureCatalog.Log(resources.ExpandedUrls);
            features["rsrc:expanded:exe_ext:log"] = MlFeatureCatalog.Log(resources.ExpandedExecutableExtensions);
            features["rsrc:expanded:staging:log"] = MlFeatureCatalog.Log(resources.ExpandedStaging);
            features["rsrc:expanded:process_name:log"] = MlFeatureCatalog.Log(resources.ExpandedProcessNames);
            features["rsrc:expansion_gain:log"] =
                MlFeatureCatalog.Log(Math.Max(0, resources.ExpandedShellTokens - resources.ShellTokens));
            features["rsrc:binary_max_entropy"] = resources.MaxEntropy;
            features["rsrc:high_entropy"] = resources.HighEntropy;
            features["rsrc:compressed"] = resources.Compressed;

            features["nested:managed"] = nested.Managed;
            features["nested:native_pe"] = nested.Native;
            features["nested:cap:families"] = nested.Families;
            foreach (var (name, _) in MlFeatureCatalog.Capabilities)
            {
                features[$"nested:cap:{name}"] = nested.Capabilities.Contains(name) ? 1 : 0;
            }

            features["nested:str:url:log"] = MlFeatureCatalog.Log(nested.Urls);
            features["nested:str:shell_token:log"] = MlFeatureCatalog.Log(nested.ShellTokens);
            features["nested:budget_exhausted"] = nested.BudgetExhausted ? 1 : 0;
        }

        private static readonly HashSet<string> NonExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
        {
            "png", "jpg", "jpeg", "gif", "bmp", "ico", "tga", "webp", "txt", "json", "xml", "cfg", "ini", "csv",
            "wav", "mp3", "ogg", "ttf", "otf", "svg", "html", "css", "md",
        };

        internal static bool IsDisguisedPe(string name, byte[] data)
        {
            if (data.Length < 2 || data[0] != (byte)'M' || data[1] != (byte)'Z')
            {
                return false;
            }

            int dot = name.LastIndexOf('.');
            return dot >= 0 && dot < name.Length - 1 && NonExecutableExtensions.Contains(name.Substring(dot + 1));
        }

        private static void AnalyzeResource(byte[] data, ResourceSummary resources, NestedSummary nested, int depth)
        {
            if (data.Length == 0)
            {
                return;
            }

            if (data.Length > 2 && data[0] == (byte)'M' && data[1] == (byte)'Z')
            {
                AnalyzeNestedAssembly(data, resources, nested, depth);
                return;
            }

            if (IsCompressed(data))
            {
                resources.Compressed++;
            }

            if (data.Length <= MaxTextResourceBytes && TryDecodeText(data, out string text))
            {
                AnalyzeText(text, resources);
                return;
            }

            if (data.Length >= 256)
            {
                double entropy = MlFeatureCatalog.ByteEntropy(data);
                resources.MaxEntropy = Math.Max(resources.MaxEntropy, entropy);
                if (entropy >= 7.2)
                {
                    resources.HighEntropy++;
                }
            }
        }

        private static void AnalyzeNestedAssembly(byte[] data, ResourceSummary resources, NestedSummary nested, int depth)
        {
            if (depth > MaxNestedDepth || nested.Visited >= MaxNestedAssemblies)
            {
                nested.BudgetExhausted = true;
                return;
            }

            nested.Visited++;
            if (!TryReadModule(data, out var assembly))
            {
                nested.Native++;
                return;
            }

            using (assembly)
            {
                var module = assembly!.MainModule;
                nested.Managed++;
                var scratch = new Dictionary<string, double>(StringComparer.Ordinal);
                var strings = AddSurface(module, data, scratch, "", depth);
                foreach (var (name, _) in MlFeatureCatalog.Capabilities)
                {
                    if (scratch[$"cap:{name}"] > 0)
                    {
                        nested.Capabilities.Add(name);
                    }
                }

                nested.Families = Math.Max(nested.Families, (int)scratch["cap:families"]);
                nested.Urls += strings.Count(MlFeatureCatalog.Url.IsMatch);
                nested.ShellTokens += strings.Count(MlFeatureCatalog.ShellToken.IsMatch);
                foreach (var resource in module.Resources.OfType<EmbeddedResource>())
                {
                    AnalyzeResource(ReadResource(resource), resources, nested, depth + 1);
                }
            }
        }

        private static void AnalyzeText(string text, ResourceSummary resources)
        {
            resources.Text++;
            int batch = BatchMarker.Matches(text).Count;
            int powerShell = PowerShellMarker.Matches(text).Count;
            int expansions = BatchScriptEmulator.CountSubstringExpansions(text);
            int shellTokens = MlFeatureCatalog.ShellToken.Matches(text).Count;
            resources.BatchMarkers += batch;
            resources.PowerShellMarkers += powerShell;
            resources.SubstringExpansions += expansions;
            resources.ShellTokens += shellTokens;
            resources.Urls += MlFeatureCatalog.Url.Matches(text).Count;
            resources.MaxExpansionDensity = Math.Max(resources.MaxExpansionDensity, expansions * 1000.0 / Math.Max(1, text.Length));
            if (batch >= 2 || powerShell >= 2 || expansions >= 4)
            {
                resources.ScriptLike++;
            }

            if (batch == 0 && expansions == 0)
            {
                return;
            }

            string expanded = BatchScriptEmulator.Join(BatchScriptEmulator.Emulate(text));
            resources.ExpandedShellTokens += MlFeatureCatalog.ShellToken.Matches(expanded).Count;
            resources.ExpandedUrls += MlFeatureCatalog.Url.Matches(expanded).Count;
            resources.ExpandedExecutableExtensions += MlFeatureCatalog.ExecutableExtension.Matches(expanded).Count;
            resources.ExpandedStaging += MlFeatureCatalog.StagingLocation.Matches(expanded).Count;
            resources.ExpandedProcessNames += MlFeatureCatalog.ProcessName.Matches(expanded).Count;
        }

        private static bool TryDecodeText(byte[] data, out string text)
        {
            text = string.Empty;
            if (data.Length >= 2 && data[0] == 0xFF && data[1] == 0xFE)
            {
                text = Encoding.Unicode.GetString(data, 2, data.Length - 2);
                return true;
            }

            int sample = Math.Min(data.Length, 4096);
            int printable = 0;
            for (int index = 0; index < sample; index++)
            {
                byte value = data[index];
                if (value is 9 or 10 or 13 || value >= 32 && value != 127)
                {
                    printable++;
                }
            }

            if (printable < sample * 0.85)
            {
                return false;
            }

            int start = data.Length >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF ? 3 : 0;
            text = Encoding.UTF8.GetString(data, start, data.Length - start);
            return text.Length > 0;
        }

        private static bool IsCompressed(byte[] data) =>
            data.Length >= 4 &&
            (data[0] == 0x1F && data[1] == 0x8B ||
             data[0] == (byte)'P' && data[1] == (byte)'K' && data[2] == 3 && data[3] == 4 ||
             data[0] == (byte)'7' && data[1] == (byte)'z' && data[2] == 0xBC && data[3] == 0xAF ||
             data[0] == (byte)'R' && data[1] == (byte)'a' && data[2] == (byte)'r' && data[3] == (byte)'!' ||
             data[0] == (byte)'M' && data[1] == (byte)'S' && data[2] == (byte)'C' && data[3] == (byte)'F');

        private static byte[] ReadResource(EmbeddedResource resource)
        {
            try
            {
                byte[] data = resource.GetResourceData();
                return data.Length <= MaxResourceBytes ? data : Array.Empty<byte>();
            }
            catch (Exception)
            {
                return Array.Empty<byte>();
            }
        }

        private static void AddDataFlow(IEnumerable<ScanFinding> findings, IDictionary<string, double> features)
        {
            var chains = findings.Where(static finding => finding.HasDataFlow)
                .Select(static finding => finding.DataFlowChain!)
                .Distinct()
                .ToList();
            features["df:chains:log"] = MlFeatureCatalog.Log(chains.Count);
            features["df:cross_method:log"] = MlFeatureCatalog.Log(chains.Count(static chain => chain.IsCrossMethod));
            foreach (DataFlowPattern pattern in Enum.GetValues(typeof(DataFlowPattern)))
            {
                features[$"df:pattern:{pattern}:log"] = MlFeatureCatalog.Log(chains.Count(chain => chain.Pattern == pattern));
            }

            int decodeTransforms = 0;
            var pairs = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach (var chain in chains)
            {
                var source = chain.Nodes.FirstOrDefault(static node => node.NodeType == DataFlowNodeType.Source);
                var sink = chain.Nodes.LastOrDefault(static node => node.NodeType == DataFlowNodeType.Sink);
                string pair = $"df:flow:{SourceCategory(source?.DataDescription)}_to_{SinkCategory(sink?.DataDescription)}";
                pairs[pair] = pairs.TryGetValue(pair, out int count) ? count + 1 : 1;
                if (chain.Nodes.Any(static node => node.NodeType == DataFlowNodeType.Transform &&
                                                   Regex.IsMatch(node.Operation ?? string.Empty,
                                                       "Base64|Decrypt|Xor|GetString|Decompress|GZip|Deflate|Aes|Rijndael",
                                                       RegexOptions.IgnoreCase)))
                {
                    decodeTransforms++;
                }
            }

            foreach (var source in new[] { "network", "file", "registry", "resource", "none" })
            {
                foreach (var sink in new[] { "load", "native_exec", "process", "file_write", "network_send", "registry_write", "none" })
                {
                    string key = $"df:flow:{source}_to_{sink}";
                    features[$"{key}:log"] = MlFeatureCatalog.Log(pairs.TryGetValue(key, out int count) ? count : 0);
                }
            }

            features["df:decode_transform:log"] = MlFeatureCatalog.Log(decodeTransforms);
        }

        private static string SourceCategory(string? description) => description switch
        {
            null => "none",
            _ when description.Contains("network data") => "network",
            _ when description.Contains("file data") => "file",
            _ when description.Contains("registry data") => "registry",
            _ when description.Contains("embedded resource") => "resource",
            _ => "none",
        };

        private static string SinkCategory(string? description) => description switch
        {
            null => "none",
            _ when description.Contains("dynamic code") => "load",
            _ when description.Contains("native shell") => "native_exec",
            _ when description.Contains("Executes process") => "process",
            _ when description.Contains("Writes to file") => "file_write",
            _ when description.Contains("Sends to network") => "network_send",
            _ when description.Contains("Writes to registry") => "registry_write",
            _ => "none",
        };

        private sealed class ResourceSummary
        {
            internal int Text;
            internal int ScriptLike;
            internal int BatchMarkers;
            internal int PowerShellMarkers;
            internal int SubstringExpansions;
            internal double MaxExpansionDensity;
            internal int ShellTokens;
            internal int Urls;
            internal int ExpandedShellTokens;
            internal int ExpandedUrls;
            internal int ExpandedExecutableExtensions;
            internal int ExpandedStaging;
            internal int ExpandedProcessNames;
            internal double MaxEntropy;
            internal int HighEntropy;
            internal int Compressed;
        }

        private sealed class NestedSummary
        {
            internal int Visited;
            internal int Managed;
            internal int Native;
            internal int Families;
            internal int Urls;
            internal int ShellTokens;
            internal bool BudgetExhausted;
            internal HashSet<string> Capabilities { get; } = new(StringComparer.Ordinal);
        }

        /// <summary>Refuses every resolution so reading never loads a referenced assembly from disk.</summary>
        private sealed class NonResolvingAssemblyResolver : IAssemblyResolver
        {
            internal static readonly NonResolvingAssemblyResolver Instance = new();

            public AssemblyDefinition Resolve(AssemblyNameReference name) => throw new AssemblyResolutionException(name);

            public AssemblyDefinition Resolve(AssemblyNameReference name, ReaderParameters parameters) =>
                throw new AssemblyResolutionException(name);

            public void Dispose()
            {
            }
        }
    }
}
