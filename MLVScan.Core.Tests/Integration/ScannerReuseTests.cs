using System.Text.Json;
using FluentAssertions;
using MLVScan.Core.Tests.TestUtilities;
using MLVScan.Models;
using MLVScan.Services;
using Mono.Cecil;
using Mono.Cecil.Cil;
using Xunit;

namespace MLVScan.Core.Tests.Integration;

/// <summary>
/// Hosts keep one <see cref="AssemblyScanner"/> for every file they scan. The corpus tests
/// use a fresh scanner per file, so these tests guard against state leaking between scans.
/// </summary>
public class ScannerReuseTests
{
    // Malicious and benign samples alternate so leaked findings, call chains or data flows
    // from one file would show up in the next. The first sample repeats at the end.
    private static readonly string[] InterleavedCorpusSamples =
    {
        "QUARANTINE/DynamicOrders.dll.di",
        "FALSE_POSITIVES/LethalLizard.ModManager.dll",
        "QUARANTINE/EndlessGraffiti.dll.di",
        "FALSE_POSITIVES/BoneLibUpdater.dll",
        "QUARANTINE/BetterWalkersHotScenes.dll.di",
        "FALSE_POSITIVES/CustomTV.dll",
        "QUARANTINE/DynamicOrders.dll.di"
    };

    [Fact]
    public void Scan_ReusedScanner_DoesNotCarryFindingsIntoTheNextAssembly()
    {
        using var folder = new TemporaryDirectory();
        var flagged = Path.Combine(folder.RootPath, "Launch.dll");
        var clean = Path.Combine(folder.RootPath, "Empty.dll");
        // A suspicious P/Invoke declaration and its caller build a call chain, which is
        // per-scan state on the scanner's call-graph builder.
        var builder = TestAssemblyBuilder.Create("Launch");
        var module = builder.Module;
        var type = builder.AddType("Example");
        var shellModule = new ModuleReference("shell32.dll");
        module.ModuleReferences.Add(shellModule);
        var shellExecute = new MethodDefinition("ShellExecuteW",
            MethodAttributes.Private | MethodAttributes.Static | MethodAttributes.HideBySig |
            MethodAttributes.PInvokeImpl, module.TypeSystem.IntPtr)
        {
            PInvokeInfo = new PInvokeInfo(PInvokeAttributes.CallConvWinapi | PInvokeAttributes.CharSetUnicode,
                "ShellExecuteW", shellModule)
        };
        foreach (var name in new[] { "hwnd", "operation", "file", "parameters", "directory" })
        {
            shellExecute.Parameters.Add(new ParameterDefinition(name, ParameterAttributes.None,
                name == "hwnd" ? module.TypeSystem.IntPtr : module.TypeSystem.String));
        }

        shellExecute.Parameters.Add(new ParameterDefinition("show", ParameterAttributes.None, module.TypeSystem.Int32));
        type.TypeDefinition.Methods.Add(shellExecute);
        type.AddMethod("OnInitializeMelon")
            .Emit(OpCodes.Ldc_I4_0).Emit(OpCodes.Conv_I)
            .EmitString("open").EmitString("cmd.exe").EmitString("/c calc").Emit(OpCodes.Ldnull)
            .EmitInt(0)
            .EmitCallInternal(shellExecute)
            .Emit(OpCodes.Pop)
            .EndMethod();
        using (var assembly = builder.Build())
        {
            assembly.Write(flagged);
        }

        using (var assembly = TestAssemblyBuilder.Create("Empty").Build())
        {
            assembly.Write(clean);
        }

        var paths = new[] { flagged, clean, flagged, clean };
        var reused = ScanWithOneScanner(paths);

        reused[1].Should().BeEmpty("the clean assembly must not inherit the previous scan's findings");
        reused[0].Should().Contain(f => f.HasCallChain,
            "the sample must exercise call-graph state for this test to mean anything");
        var fresh = new[] { ScanFresh(flagged), ScanFresh(clean) };
        MismatchedScans(paths, reused, i => fresh[i % 2]).Should().BeEmpty();
    }

    [SkippableFact]
    public void Scan_ReusedScanner_MatchesFreshScannersAcrossInterleavedCorpusSamples()
    {
        var root = FindWorkspaceRoot();
        Skip.If(root == null, "QUARANTINE and FALSE_POSITIVES folders are not available in CI.");

        var paths = InterleavedCorpusSamples.Select(sample => Path.Combine(root!, sample)).ToArray();
        var missing = paths.Where(path => !File.Exists(path)).ToList();
        Skip.If(missing.Count > 0, $"Corpus samples not found: {string.Join(", ", missing)}");

        var reused = ScanWithOneScanner(paths);
        var fresh = new IReadOnlyList<ScanFinding>[paths.Length];
        Parallel.For(0, paths.Length, i => fresh[i] = ScanFresh(paths[i]));

        MismatchedScans(paths, reused, i => fresh[i]).Should().BeEmpty(
            "every sample scanned by a reused scanner should match a fresh scan of the same file");

        reused[0].Should().NotBeEmpty("the malicious samples must produce findings for this test to mean anything");
    }

    // Report sample names only. Fingerprints are large JSON strings that make poor failure output.
    private static List<string> MismatchedScans(IReadOnlyList<string> paths,
        IReadOnlyList<IReadOnlyList<ScanFinding>> reused, Func<int, IReadOnlyList<ScanFinding>> fresh)
    {
        var mismatches = new List<string>();
        for (var i = 0; i < paths.Count; i++)
        {
            var expected = fresh(i);
            var actual = reused[i];
            if (Fingerprint(actual) != Fingerprint(expected) ||
                Disposition(paths[i], actual) != Disposition(paths[i], expected))
            {
                mismatches.Add($"#{i} {Path.GetFileName(paths[i])}: {actual.Count} findings reused, {expected.Count} fresh");
            }
        }

        return mismatches;
    }

    private static IReadOnlyList<ScanFinding>[] ScanWithOneScanner(IReadOnlyList<string> paths)
    {
        var scanner = new AssemblyScanner(RuleFactory.CreateDefaultRules());
        return paths.Select(path => (IReadOnlyList<ScanFinding>)scanner.Scan(path).ToList()).ToArray();
    }

    private static IReadOnlyList<ScanFinding> ScanFresh(string path) =>
        new AssemblyScanner(RuleFactory.CreateDefaultRules()).Scan(path).ToList();

    private static string Fingerprint(IEnumerable<ScanFinding> findings) =>
        JsonSerializer.Serialize(findings.Select(f => new
        {
            f.Location,
            f.Severity,
            f.RuleId,
            f.Description,
            f.CodeSnippet,
            f.RiskScore,
            f.Attributes,
            f.BypassCompanionCheck,
            f.CallChain,
            f.DataFlowChain
        }));

    private static string Disposition(string path, IReadOnlyList<ScanFinding> findings)
    {
        var dto = ScanResultMapper.ToDto(findings, Path.GetFileName(path), File.ReadAllBytes(path), false);
        var families = dto.ThreatFamilies?.Select(match => match.FamilyId) ?? Enumerable.Empty<string>();
        return $"{dto.Disposition?.Classification}|{dto.Disposition?.BlockingRecommended}|{string.Join(",", families)}";
    }

    private static string? FindWorkspaceRoot()
    {
        for (var dir = Directory.GetCurrentDirectory(); dir != null; dir = Directory.GetParent(dir)?.FullName)
        {
            if (Directory.Exists(Path.Combine(dir, "QUARANTINE")) &&
                Directory.Exists(Path.Combine(dir, "FALSE_POSITIVES")))
            {
                return dir;
            }
        }

        return null;
    }
}
