using FluentAssertions;
using Microsoft.CodeAnalysis;
using MLVScan.Core.Tests.SyntheticThreats;
using MLVScan.Models;
using MLVScan.Models.Dto;
using MLVScan.Services;
using Xunit;
using Xunit.Abstractions;

namespace MLVScan.Core.Tests.Integration;

/// <summary>
/// Scans inert recreations of confirmed malware behavior. Expected families, variants, and findings were taken
/// from recorded MLVScan reports of the original samples; see SyntheticThreats/README.md.
/// These tests need no local corpus, so they also run in CI.
/// </summary>
public class SyntheticThreatFamilyTests
{
    private const string WebDownload = "family-webdownload-stage-exec-v3";
    private const string ObfuscatedLoader = "family-obfuscated-metadata-loader-v2";
    private const string BlockchainJava = "family-blockchain-java-stager-v1";

    private readonly ITestOutputHelper _output;

    public SyntheticThreatFamilyTests(ITestOutputHelper output) => _output = output;

    /// <summary>Sample, family, variant, and the "rule:minimum severity" findings recorded for the originals.</summary>
    public static TheoryData<string, string, string, string> FamilySamples => new()
    {
        { "WebDownloadTempScript", WebDownload, "webdownload-temp-ps1-hidden-powershell", "DataInfiltrationRule:High ProcessStartRule:Critical" },
        { "WebDownloadScriptPathProbe", WebDownload, "webdownload-temp-ps1-hidden-powershell", "DataInfiltrationRule:High ProcessStartRule:Critical ProcessStartRule:Medium" },
        { "WebDownloadHttpClientScript", WebDownload, "webdownload-temp-ps1-hidden-powershell", "DataInfiltrationRule:High ProcessStartRule:Critical PersistenceRule:Medium" },
        { "WebDownloadTempBatch", WebDownload, "webdownload-temp-batch-hidden-cmd", "DataInfiltrationRule:High ProcessStartRule:Critical" },
        { "WebDownloadTempExecutable", WebDownload, "webdownload-temp-exe-direct-launch", "DataInfiltrationRule:High ProcessStartRule:Critical" },
        { "WebDownloadSyncBatch", WebDownload, "webdownload-temp-hidden-launch-generic", "DataInfiltrationRule:High ProcessStartRule:Critical" },
        { "WebDownloadModFolderInstaller", WebDownload, "webdownload-temp-hidden-launch-generic", "ProcessStartRule:Critical" },
        { "WebDownloadAppDataPair", WebDownload, "webdownload-temp-hidden-launch-generic", "DataInfiltrationRule:High ProcessStartRule:Critical" },
        { "WebDownloadRetryHelpers", WebDownload, "webdownload-staged-exe-direct-launch", "CoordinatedPayloadDeliveryRule:Critical ProcessStartRule:High" },
        { "WebDownloadLayeredFallback", WebDownload, "webdownload-temp-batch-hidden-cmd", "DataInfiltrationRule:High ProcessStartRule:Critical" },
        { "FakeSystemBinaryDownload", WebDownload, "webdownload-temp-hidden-launch-generic", "ProcessStartRule:Critical AssemblyDynamicLoadRule:High DataFlowAnalysis:Critical" },
        { "FakeSystemBinaryDownload", "family-dynamic-assembly-reflection-loader-v2", "dynamic-code-loader-hidden-system-process", "ProcessStartRule:Critical AssemblyDynamicLoadRule:High" },
        { "PowerShellIwrBatch", "family-powershell-iwr-dlbat-v1", "powershell-iwr-dlbat-cleanup", "ProcessStartRule:Critical" },
        { "FakeImageResourceLoader", "family-powershell-iwr-dlbat-v1", "powershell-iwr-dlbat-cleanup", "AssemblyDynamicLoadRule:Critical ProcessStartRule:Critical ReflectionRule:High" },
        { "ResourceShellExecuteScript", "family-resource-shell32-tempcmd-v2", "resource-shell32-tempcmd-shell32", "DllImportRule:Critical EmbeddedResourceScriptRule:High" },
        { "ResourceScriptReflectiveStart", "family-embedded-resource-script-stager-v1", "embedded-resource-powershell-download-tempbat", "EmbeddedResourceScriptRule:High ProcessStartRule:High ReflectionRule:High" },
        { "CurlPipeShell", "family-remote-script-pipe-shell-v1", "curl-pipe-cmd-remote-script", "ProcessStartRule:Critical" },
        { "RemoteProfileShellCommand", "family-remote-text-shell-exec-v1", "remote-text-hidden-shell-command", "CoordinatedPayloadDeliveryRule:Critical ProcessStartRule:High" },
        { "ArchiveRunKeyDropper", "family-pawns-app-dropper-v1", "archive-userprofile-runkey-hidden-launch", "CoordinatedPayloadDeliveryRule:Critical DataInfiltrationRule:High ProcessStartRule:Critical RegistryRule:Critical" },
        { "NumericReflectiveLauncher", "family-encoded-powershell-tempcmd-stager-v1", "numeric-decoded-iwr-tempcmd-hidden-launch", "EncodedStringLiteralRule:High EncodedStringPipelineRule:High" },
        { "NumericSegmentedLauncher", "family-encoded-powershell-tempcmd-stager-v1", "numeric-decoded-iwr-tempcmd-hidden-launch", "EncodedStringLiteralRule:Critical EncodedStringPipelineRule:High ObfuscatedReflectiveExecutionRule:Critical" },
        { "HexRemoteConfigLauncher", "family-hex-remote-config-tempcmd-stager-v1", "hex-config-reflective-tempcmd-hidden-cmd", "ObfuscatedReflectiveExecutionRule:Critical" },
        { "AssemblyDescriptionLauncher", ObfuscatedLoader, "assembly-description-encoded-hidden-launcher", "EncodedStringLiteralRule:Critical" },
        { "Base64TempBatch", ObfuscatedLoader, "base64-tempbat-hidden-cmd", "Base64Rule:Low MultiSignalDetection:High PersistenceRule:Medium ProcessStartRule:Critical" },
        { "Base64UrlDownload", ObfuscatedLoader, "obfuscated-reflective-hidden-process-launch", "Base64Rule:Low MultiSignalDetection:High ObfuscatedReflectiveExecutionRule:Critical ProcessStartRule:Critical" },
        { "Base64UrlDownload", WebDownload, "webdownload-temp-hidden-launch-generic", "ProcessStartRule:Critical" },
        { "Base64DoubleEncodedCommand", ObfuscatedLoader, "obfuscated-reflective-hidden-process-launch", "Base64Rule:Low MultiSignalDetection:High ObfuscatedReflectiveExecutionRule:High ProcessStartRule:Critical" },
        { "ObfuscatedByteArrayLauncher", ObfuscatedLoader, "obfuscated-reflective-hidden-process-launch", "Base64Rule:Low ObfuscatedReflectiveExecutionRule:High ProcessStartRule:High" },
        { "BlockchainJavaStager", BlockchainJava, "evm-resolved-jar-runas", "CoordinatedPayloadDeliveryRule:Critical EncodedStringPipelineRule:High ProcessStartRule:High" },
        { "BlockchainEmbeddedJarBootstrap", BlockchainJava, "evm-resolved-jar-runas", "CoordinatedPayloadDeliveryRule:Critical EmbeddedArchivePayloadRule:High EncodedStringPipelineRule:High ProcessStartRule:High" },
    };

    [Theory]
    [MemberData(nameof(FamilySamples))]
    public void Scan_SyntheticThreat_MatchesTheFamilyRecordedForTheOriginal(
        string sample, string expectedFamily, string expectedVariant, string expectedFindings)
    {
        var dto = Scan(sample);

        dto.ThreatFamilies.Should().Contain(match =>
            match.FamilyId == expectedFamily && match.VariantId == expectedVariant && !match.ExactHashMatch);
        dto.Disposition!.Classification.Should().Be("KnownThreat");
        dto.Disposition.BlockingRecommended.Should().BeTrue();
        AssertFindings(dto, expectedFindings);
    }

    public static TheoryData<string, string> FamiliesBySample
    {
        get
        {
            var data = new TheoryData<string, string>();
            foreach (var row in FamilySamples)
            {
                data.Add((string)row[0], (string)row[1]);
            }

            return data;
        }
    }

    // Debug builds hoist more locals and space IL out, so a less specific variant is acceptable. The family is not.
    [SkippableTheory]
    [MemberData(nameof(FamiliesBySample))]
    public void Scan_SyntheticThreatBuiltInDebug_KeepsTheFamily(string sample, string expectedFamily)
    {
        Skip.If(sample == "WebDownloadRetryHelpers",
            "Known detection gap: a Debug async download helper keeps the bytes in a state-machine field, " +
            "which CoordinatedPayloadDeliveryRule does not link to File.WriteAllBytes.");

        var dto = Scan(sample, OptimizationLevel.Debug);

        dto.ThreatFamilies.Should().Contain(match => match.FamilyId == expectedFamily && !match.ExactHashMatch);
        dto.Disposition!.Classification.Should().Be("KnownThreat");
        dto.Disposition.BlockingRecommended.Should().BeTrue();
    }

    [Fact]
    public void Scan_EmbeddedPatchLoader_IsSuspiciousWithoutAFamily()
    {
        var dto = Scan("EmbeddedPatchLoader");

        dto.Disposition!.Classification.Should().Be("Suspicious");
        dto.ThreatFamilies.Should().BeNullOrEmpty();
        AssertFindings(dto, "AssemblyDynamicLoadRule:Critical ReflectionRule:High");
    }

    [Fact]
    public void Scan_ResourceShellExecuteScript_KeepsCallChainInvocationAndDataFlow()
    {
        var finding = ScanFindings("ResourceShellExecuteScript").Where(f => f.RuleId == "DllImportRule")
            .Should().ContainSingle("the P/Invoke declaration and its call site are one finding").Subject;

        finding.Description.Should().Contain("lpFile=\"%TEMP%/<guid>.cmd\"").And.Contain("nShow=0")
            .And.ContainEquivalentOf("embedded resource");
        finding.CallChain!.Nodes.Select(node => node.NodeType).Should()
            .Contain([CallChainNodeType.EntryPoint, CallChainNodeType.SuspiciousDeclaration]);
        finding.DataFlowChain!.Pattern.Should().Be(DataFlowPattern.EmbeddedResourceDropAndExecute);
    }

    [Fact]
    public void Scan_WebDownloadTempScript_ExposesResolvedLaunchAttributes()
    {
        var launch = Scan("WebDownloadTempScript").Findings.Single(finding => finding.RuleId == "ProcessStartRule");

        launch.Attributes!.Target.Should().Be("powershell.exe");
        launch.Attributes.TargetKind.Should().Be(nameof(FindingTargetKind.Script));
        launch.Attributes.Indicators.Should().Contain("WindowStyle=Hidden");
    }

    [Fact]
    public void EverySample_IsCoveredAndUsesOnlyReservedHosts()
    {
        var covered = FamilySamples.Select(row => (string)row[0])
            .Concat(["EmbeddedPatchLoader", "FakeImagePayload"]);
        SyntheticThreatCompiler.SampleNames.Should().BeEquivalentTo(covered.Distinct());

        foreach (var sample in SyntheticThreatCompiler.SampleNames)
        {
            var hosts = System.Text.RegularExpressions.Regex
                .Matches(SyntheticThreatCompiler.ReadSource(sample), @"https?://([^/:\s""'\\]+)")
                .Select(match => match.Groups[1].Value);
            hosts.Should().OnlyContain(host => host.EndsWith(".example.invalid", StringComparison.Ordinal),
                "{0} must never name a reachable host", sample);
        }
    }

    private static List<ScanFinding> ScanFindings(string sample, OptimizationLevel level = OptimizationLevel.Release)
    {
        using var stream = new MemoryStream(SyntheticThreatCompiler.Compile(sample, level), writable: false);
        return new AssemblyScanner(RuleFactory.CreateDefaultRules()).Scan(stream, sample + ".dll").ToList();
    }

    private ScanResultDto Scan(string sample, OptimizationLevel level = OptimizationLevel.Release)
    {
        var dto = ScanResultMapper.ToDto(
            ScanFindings(sample, level), sample + ".dll", SyntheticThreatCompiler.Compile(sample, level), true);

        _output.WriteLine($"{sample} ({level}) => {dto.Disposition!.Classification}: " + string.Join(", ",
            dto.ThreatFamilies?.Select(match => $"{match.FamilyId}/{match.VariantId}") ?? []));
        foreach (var finding in dto.Findings)
        {
            _output.WriteLine($"  {finding.RuleId}:{finding.Severity} @ {finding.Location}: {finding.Description}");
        }

        return dto;
    }

    private static void AssertFindings(ScanResultDto dto, string expectedFindings)
    {
        foreach (var expected in expectedFindings.Split(' '))
        {
            var parts = expected.Split(':');
            var minimum = Enum.Parse<Severity>(parts[1]);
            dto.Findings.Should().Contain(
                finding => finding.RuleId == parts[0] && Enum.Parse<Severity>(finding.Severity) >= minimum,
                "the original sample's recorded report contains {0}", expected);
        }
    }
}
