using System.Collections.Concurrent;
using System.Globalization;
using System.IO.Compression;
using System.Text;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace MLVScan.Core.Tests.SyntheticThreats;

/// <summary>
/// Compiles the inert threat recreations in <c>SyntheticThreats/Samples</c> to in-memory assemblies.
/// The output is only ever read as bytes by the scanner: it is not written to disk, loaded, or executed.
/// </summary>
internal static class SyntheticThreatCompiler
{
    /// <summary>Single-byte key used by the <c>@xor:</c> marker and by the decoders in the samples.</summary>
    private const byte XorKey = 0x5A;

    private const string StubsName = "ModLoaderStubs";

    private static readonly ConcurrentDictionary<(string Name, OptimizationLevel Level), Lazy<byte[]>> Cache = new();

    private static readonly Lazy<IReadOnlyList<MetadataReference>> FrameworkReferences = new(static () =>
        ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!)
        .Split(Path.PathSeparator)
        .Where(static path => Path.GetFileName(path) is var file &&
                              (file.StartsWith("System.", StringComparison.Ordinal) ||
                               file is "Microsoft.Win32.Registry.dll" or "mscorlib.dll" or "netstandard.dll"))
        .Select(static path => (MetadataReference)MetadataReference.CreateFromFile(path))
        .ToArray());

    public static byte[] Compile(string sampleName, OptimizationLevel level = OptimizationLevel.Release) =>
        Cache.GetOrAdd((sampleName, level), static key => new Lazy<byte[]>(() => CompileCore(key.Name, key.Level))).Value;

    public static IReadOnlyList<string> SampleNames { get; } = typeof(SyntheticThreatCompiler).Assembly
        .GetManifestResourceNames()
        .Where(static name => name.StartsWith("SyntheticThreats/", StringComparison.Ordinal))
        .Select(static name => Path.GetFileNameWithoutExtension(name["SyntheticThreats/".Length..]))
        .Where(static name => name != StubsName)
        .Order(StringComparer.Ordinal)
        .ToArray();

    public static string ReadSource(string sampleName)
    {
        using var stream = typeof(SyntheticThreatCompiler).Assembly
            .GetManifestResourceStream($"SyntheticThreats/{sampleName}.cs")
            ?? throw new ArgumentException($"Unknown synthetic threat sample '{sampleName}'.", nameof(sampleName));
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    private static byte[] CompileCore(string sampleName, OptimizationLevel level)
    {
        var source = ReadSource(sampleName);
        var directives = ReadDirectives(source);
        var tree = CSharpSyntaxTree.ParseText(source, new CSharpParseOptions(LanguageVersion.Latest));
        var root = new MarkerRewriter().Visit(tree.GetRoot());

        var references = FrameworkReferences.Value.ToList();
        if (sampleName != StubsName)
        {
            references.Add(MetadataReference.CreateFromImage(Compile(StubsName)));
        }

        var compilation = CSharpCompilation.Create(
            directives.GetValueOrDefault("assembly", sampleName),
            [CSharpSyntaxTree.Create((CSharpSyntaxNode)root!, (CSharpParseOptions)tree.Options)],
            references,
            new CSharpCompilationOptions(
                OutputKind.DynamicallyLinkedLibrary,
                optimizationLevel: level,
                allowUnsafe: true,
                deterministic: true));

        using var output = new MemoryStream();
        var result = compilation.Emit(output, manifestResources: CreateResources(directives, level));
        if (!result.Success)
        {
            throw new InvalidOperationException(
                $"Synthetic threat sample '{sampleName}' did not compile:{Environment.NewLine}" +
                string.Join(Environment.NewLine, result.Diagnostics.Where(static d => d.Severity == DiagnosticSeverity.Error)));
        }

        return output.ToArray();
    }

    // Header lines: "// assembly: Name", "// resource-text: Name = text", "// resource-sample: Name = OtherSample".
    private static Dictionary<string, string> ReadDirectives(string source) => source
        .Split('\n')
        .Select(static line => line.Trim())
        .Where(static line => line.StartsWith("// ", StringComparison.Ordinal))
        .Select(static line => line[3..].Split(": ", 2))
        .Where(static parts => parts.Length == 2 && parts[0] is "assembly" or "resource-text" or "resource-sample")
        .ToDictionary(static parts => parts[0], static parts => parts[1], StringComparer.Ordinal);

    private static List<ResourceDescription> CreateResources(
        Dictionary<string, string> directives, OptimizationLevel level)
    {
        var resources = new List<ResourceDescription>();
        if (directives.TryGetValue("resource-text", out var text))
        {
            var parts = text.Split(" = ", 2);
            resources.Add(new ResourceDescription(parts[0],
                () => new MemoryStream(Encoding.UTF8.GetBytes(parts[1].Replace("\\n", "\r\n", StringComparison.Ordinal))), true));
        }

        if (directives.TryGetValue("resource-sample", out var nested))
        {
            var parts = nested.Split(" = ", 2);
            resources.Add(new ResourceDescription(parts[0], () => new MemoryStream(Compile(parts[1], level)), true));
        }

        return resources;
    }

    /// <summary>
    /// Expands readable markers in string literals into the encodings the original samples used, so that the
    /// checked-in sources stay reviewable and contain no opaque blobs.
    /// </summary>
    private sealed class MarkerRewriter : CSharpSyntaxRewriter
    {
        public override SyntaxNode? VisitLiteralExpression(LiteralExpressionSyntax node)
        {
            if (!node.IsKind(SyntaxKind.StringLiteralExpression) ||
                node.Token.ValueText is not ['@', ..] value ||
                value.IndexOf(':', StringComparison.Ordinal) is var separator && separator < 0)
            {
                return base.VisitLiteralExpression(node);
            }

            var text = value[(separator + 1)..];
            return value[1..separator] switch
            {
                "dash" => Text(Numeric(text, "-")),
                "underscore" => Text(Numeric(text, "_")),
                "dash-list" => Text(string.Join('`', text.Split('|').Select(static part => Numeric(part, "-")))),
                "hex" => Text(Convert.ToHexString(Encoding.UTF8.GetBytes(text)).ToLowerInvariant()),
                "base64" => Text(Base64(text)),
                "base64-twice" => Text(Base64(Base64(text))),
                "bytes" => Bytes(Encoding.UTF8.GetBytes(text)),
                "xor" => Bytes(Encoding.UTF8.GetBytes(text).Select(static b => (byte)(b ^ XorKey)).ToArray()),
                "zip" => Bytes(CreateInertArchive(text)),
                var marker => throw new InvalidOperationException($"Unknown encoding marker '@{marker}:'.")
            };
        }

        private static LiteralExpressionSyntax Text(string value) =>
            SyntaxFactory.LiteralExpression(SyntaxKind.StringLiteralExpression, SyntaxFactory.Literal(value));

        private static ExpressionSyntax Bytes(byte[] value) =>
            SyntaxFactory.ParseExpression($"new byte[] {{ {string.Join(", ", value)} }}");

        private static string Base64(string value) => Convert.ToBase64String(Encoding.UTF8.GetBytes(value));

        private static string Numeric(string value, string separator) =>
            string.Join(separator, value.Select(static c => ((int)c).ToString(CultureInfo.InvariantCulture)));

        // A real ZIP container whose only entry is explanatory text: no class files, nothing runnable.
        private static byte[] CreateInertArchive(string entryText)
        {
            using var buffer = new MemoryStream();
            using (var archive = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
            {
                var entry = archive.CreateEntry("INERT.txt", CompressionLevel.NoCompression);
                entry.LastWriteTime = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
                using var writer = new StreamWriter(entry.Open());
                writer.Write(string.Concat(Enumerable.Repeat(entryText + "\n", 1 + 1024 / entryText.Length)));
            }

            return buffer.ToArray();
        }
    }
}
