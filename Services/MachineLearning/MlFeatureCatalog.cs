using System.Text.RegularExpressions;

namespace MLVScan.Services.MachineLearning
{
    /// <summary>
    /// Fixed capability families and string-shape patterns shared by every ML feature group.
    /// </summary>
    /// <remarks>
    /// Capability patterns match <c>Namespace.Type::Member</c> API spellings and are a verbatim port of
    /// the research pipeline's <c>static-surface-v1</c> catalog so the two extractors stay comparable.
    /// A pattern names a capability, never a sample identity.
    /// </remarks>
    internal static class MlFeatureCatalog
    {
        internal static readonly IReadOnlyList<(string Name, Regex Pattern)> Capabilities = new[]
        {
            ("process", @"System\.Diagnostics\.Process(StartInfo)?::"),
            ("network", @"^System\.Net\.|UnityEngine\.Networking\.|^UnityEngine\.WWW::"),
            ("dynamic_load", @"Assembly::Load|AppDomain::Load|Activator::CreateInstance"),
            ("reflection_invoke", @"MethodBase::Invoke|Type::InvokeMember|Delegate::CreateDelegate|Type::GetType$"),
            ("reflection_write", @"(PropertyInfo|FieldInfo)::SetValue"),
            ("registry", @"^Microsoft\.Win32\.Registry"),
            ("file_write", @"System\.IO\.File::(Write|Create|Copy|Move|Delete|Open|AppendAll)|FileStream::\.ctor|" +
                           @"StreamWriter::\.ctor|System\.IO\.Directory::(Delete|Move)"),
            ("resource_read", @"::GetManifestResourceStream"),
            ("encoding", @"Convert::FromBase64String|Convert::FromHexString"),
            ("cryptography", @"^System\.Security\.Cryptography\."),
            ("native_interop", @"Marshal::(GetDelegateForFunctionPointer|GetFunctionPointerForDelegate|Copy|AllocHGlobal)"),
            ("environment", @"Environment::(GetFolderPath|ExpandEnvironmentVariables|GetEnvironmentVariable)|" +
                            @"Path::GetTempPath"),
            ("compression", @"^System\.IO\.Compression\."),
            ("threading_delay", @"Task::Delay|Thread::Sleep"),
        }.Select(static item => (item.Item1, new Regex(item.Item2, RegexOptions.CultureInvariant))).ToArray();

        /// <summary>Capability families treated as sensitive sinks for call-graph reachability.</summary>
        internal static readonly IReadOnlyList<string> SinkFamilies = new[]
        {
            "process", "network", "dynamic_load", "file_write", "native_interop", "registry", "reflection_invoke"
        };

        internal static readonly Regex Url = new(@"https?://", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        internal static readonly Regex Base64 = new(@"^[A-Za-z0-9+/]{40,}={0,2}$", RegexOptions.CultureInvariant);

        internal static readonly Regex Hex = new(@"^(0x)?[0-9A-Fa-f]{40,}$", RegexOptions.CultureInvariant);

        internal static readonly Regex ShellToken = new(
            @"powershell|cmd\.exe|/c |rundll32|regsvr32|mshta|bitsadmin|certutil|-enc|" +
            @"-executionpolicy|\bbypass\b|curl |wget ",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        internal static readonly Regex ExecutableExtension = new(
            @"\.(exe|dll|bat|cmd|ps1|vbs|vbe|js|jse|hta|scr|jar|msi|lnk|com)\b",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        internal static readonly Regex StagingLocation = new(
            @"%temp%|%tmp%|\\temp\\|appdata|localappdata|programdata|\\startup\\|\$env:|gettemppath|" +
            @"temporary internet|folder (applicationdata|localapplicationdata|commonapplicationdata|startup|temp)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        internal static readonly Regex ProcessName = new(
            @"\b(powershell|pwsh|cmd|mshta|rundll32|wscript|cscript|regsvr32|certutil|bitsadmin|curl|wget|" +
            @"javaw?|schtasks|reg|msiexec|conhost)(\.exe)?\b",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        internal static readonly Regex SensitiveApiName = new(
            @"System\.Diagnostics\.Process|ProcessStartInfo|\bStart\b|Assembly|\bLoad(From|File)?\b|GetMethod|" +
            @"\bInvoke\b|CreateInstance|WebClient|HttpClient|Download(String|Data|File)|UploadString|" +
            @"FromBase64String|ShellExecute|VirtualAlloc|CreateThread|GetProcAddress|LoadLibrary|Registry|" +
            @"Environment|GetFolderPath",
            RegexOptions.CultureInvariant);

        internal static double Log(double value) => Math.Log(1 + Math.Max(0, value));

        /// <summary>Counts Unicode code points, matching the research pipeline's Python string lengths.</summary>
        internal static int CodePointLength(string text)
        {
            int length = 0;
            for (int index = 0; index < text.Length; index++)
            {
                if (char.IsHighSurrogate(text[index]) && index + 1 < text.Length && char.IsLowSurrogate(text[index + 1]))
                {
                    index++;
                }

                length++;
            }

            return length;
        }

        /// <summary>Shannon entropy over code points, in bits per symbol.</summary>
        internal static double Entropy(string text)
        {
            if (text.Length == 0)
            {
                return 0;
            }

            var counts = new Dictionary<int, int>();
            int total = 0;
            for (int index = 0; index < text.Length; index++)
            {
                int codePoint = text[index];
                if (char.IsHighSurrogate(text[index]) && index + 1 < text.Length && char.IsLowSurrogate(text[index + 1]))
                {
                    codePoint = char.ConvertToUtf32(text[index], text[index + 1]);
                    index++;
                }

                counts[codePoint] = counts.TryGetValue(codePoint, out int count) ? count + 1 : 1;
                total++;
            }

            return -counts.Values.Sum(count => (double)count / total * Math.Log((double)count / total, 2));
        }

        /// <summary>Shannon entropy over bytes, in bits per byte.</summary>
        internal static double ByteEntropy(byte[] data)
        {
            if (data.Length == 0)
            {
                return 0;
            }

            var counts = new int[256];
            foreach (byte value in data)
            {
                counts[value]++;
            }

            double entropy = 0;
            foreach (int count in counts)
            {
                if (count > 0)
                {
                    double p = (double)count / data.Length;
                    entropy -= p * Math.Log(p, 2);
                }
            }

            return entropy;
        }
    }
}
