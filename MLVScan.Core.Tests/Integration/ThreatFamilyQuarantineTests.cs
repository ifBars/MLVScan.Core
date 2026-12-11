using FluentAssertions;
using System.Text;
using MLVScan.Models;
using MLVScan.Models.Dto;
using MLVScan.Models.ThreatIntel;
using MLVScan.Services;
using MLVScan.Services.ThreatIntel;
using Xunit;
using Xunit.Abstractions;
using Xunit.Sdk;

namespace MLVScan.Core.Tests.Integration;

public class ThreatFamilyQuarantineTests
{
    private static readonly HashSet<string> TrackedQuarantineSamples = new(StringComparer.OrdinalIgnoreCase)
    {
        "CustomTV_IL2CPP.dll.di",
        "DynamicOrders.dll.di",
        "EndlessGraffiti.dll.di",
        "FasterGrowth.dll.di",
        "LongLastingFertilizer.dll.di",
        "MelonLoaderMod55.dll.di",
        "MoreTrees.dll.di",
        "NoMoreTrash.dll.di",
        "NoPolice.dll.di",
        "PlayMakerX.dll.di",
        "RandomSkins.dll.di",
        "RealRadio.dll.di",
        "RentalCars.dll.di",
        "newauth.dll.di",
        "S1API.Il2Cpp.MelonLoader.dll.di",
        "ScheduleIMoreNpcs.dll.di",
        "Skitching.dll.di",
        "StorageHub.dll.di",
        "UniverseLib.Mono.dll.di",
        "UnlimitedGraffiti.dll.di",
        "vortex_backuprtilizer.dll.di",
        "AASC.dll.di",
        "BetterSwimming.dll.di",
        "FortnitePirateToken.dll.di",
        "MinigunMod.dll.di",
        "NoSharedMoney.dll.di",
        "BetterWalkersHotScenes.dll.di"
    };

    private static readonly string[] NewQuarantineSubFolders =
    [
        "TwelvePlayerExpansion",
        "malware-suspicious-with-findings",
        "malware-clean-zero-findings",
        "malware-clean-with-findings"
    ];

    private static readonly HashSet<string> RecursiveSamplesAwaitingBehaviorModel = new(StringComparer.OrdinalIgnoreCase)
    {
        @"malware-suspicious-with-findings\RexonV5Menu.dll.di"
    };

    private static readonly HashSet<string> RecursiveNonMaliciousPackageCompanions = new(StringComparer.OrdinalIgnoreCase)
    {
        @"BetterPatrols1\bin\Win64_Shipping_Client\0Harmony.dll.di",
        @"BetterPatrols1\bin\Win64_Shipping_Client\MCMv5.dll.di",
        @"BetterPatrols1\bin\Win64_Shipping_Client\Newtonsoft.Json.dll.di",
        @"BetterPatrols1\bin\Win64_Shipping_Client\System.Management.dll.di",
        @"BetterPatrols1\bin\Win64_Shipping_Client\System.Numerics.Vectors.dll.di",
        @"BetterPatrols2\bin\Win64_Shipping_Client\0Harmony.dll.di",
        @"BetterPatrols2\bin\Win64_Shipping_Client\MCMv5.dll.di",
        @"BetterPatrols2\bin\Win64_Shipping_Client\Newtonsoft.Json.dll.di",
        @"BetterPatrols2\bin\Win64_Shipping_Client\System.Management.dll.di",
        @"BetterPatrols2\bin\Win64_Shipping_Client\System.Numerics.Vectors.dll.di",
        @"BloodAndBanners\bin\Win64_Shipping_Client\BloodAndBanners.dll.di"
    };

    private readonly ITestOutputHelper _output;
    private readonly string? _quarantineFolder;

    public ThreatFamilyQuarantineTests(ITestOutputHelper output)
    {
        _output = output;
        _quarantineFolder = FindQuarantineFolder();
    }

    [SkippableTheory]
    [InlineData("NoMoreTrash.dll.di", "family-resource-shell32-tempcmd-v2")]
    [InlineData("CustomTV_IL2CPP.dll.di", "family-resource-shell32-tempcmd-v2")]
    [InlineData("RealRadio.dll.di", "family-resource-shell32-tempcmd-v2")]
    [InlineData("S1API.Il2Cpp.MelonLoader.dll.di", "family-resource-shell32-tempcmd-v2")]
    [InlineData("EndlessGraffiti.dll.di", "family-powershell-iwr-dlbat-v1")]
    [InlineData("FasterGrowth.dll.di", "family-powershell-iwr-dlbat-v1")]
    [InlineData("PlayMakerX.dll.di", "family-powershell-iwr-dlbat-v1")]
    [InlineData("DynamicOrders.dll.di", "family-webdownload-stage-exec-v3")]
    [InlineData("LongLastingFertilizer.dll.di", "family-webdownload-stage-exec-v3")]
    [InlineData("MoreTrees.dll.di", "family-webdownload-stage-exec-v3")]
    [InlineData("MelonLoaderMod55.dll.di", "family-webdownload-stage-exec-v3")]
    [InlineData("NoPolice.dll.di", "family-webdownload-stage-exec-v3")]
    [InlineData("RentalCars.dll.di", "family-webdownload-stage-exec-v3")]
    [InlineData("RandomSkins.dll.di", "family-webdownload-stage-exec-v3")]
    [InlineData("newauth.dll.di", "family-obfuscated-metadata-loader-v2")]
    [InlineData("ScheduleIMoreNpcs.dll.di", "family-obfuscated-metadata-loader-v2")]
    [InlineData("Skitching.dll.di", "family-webdownload-stage-exec-v3")]
    [InlineData("StorageHub.dll.di", "family-webdownload-stage-exec-v3")]
    [InlineData("UnlimitedGraffiti.dll.di", "family-webdownload-stage-exec-v3")]
    [InlineData("vortex_backuprtilizer.dll.di", "family-webdownload-stage-exec-v3")]
    [InlineData("AASC.dll.di", "family-webdownload-stage-exec-v3")]
    [InlineData("BetterSwimming.dll.di", "family-webdownload-stage-exec-v3")]
    [InlineData("FortnitePirateToken.dll.di", "family-webdownload-stage-exec-v3")]
    [InlineData("MinigunMod.dll.di", "family-webdownload-stage-exec-v3")]
    [InlineData("NoSharedMoney.dll.di", "family-webdownload-stage-exec-v3")]
    [InlineData("BetterWalkersHotScenes.dll.di", "family-webdownload-stage-exec-v3")]
    [InlineData(@"malware-clean-with-findings\GUITweaks.dll.di", "family-powershell-iwr-dlbat-v1")]
    [InlineData(@"malware-clean-with-findings\MegaMenu.dll.di", "family-hex-remote-config-tempcmd-stager-v1")]
    [InlineData(@"malware-clean-zero-findings\CopyPasteFilterHotkeys_IL2Cpp.dll.di", "family-hex-remote-config-tempcmd-stager-v1")]
    [InlineData(@"malware-clean-zero-findings\UnlimitedBatteries.dll.di", "family-obfuscated-metadata-loader-v2")]
    public void Scan_QuarantineSample_ShouldEmitExpectedThreatFamily(string filename, string expectedFamilyId)
    {
        var path = GetSamplePath(filename);
        var assemblyBytes = File.ReadAllBytes(path);
        var scanner = new AssemblyScanner(RuleFactory.CreateDefaultRules());

        var findings = scanner.Scan(path).ToList();
        var dto = ScanResultMapper.ToDto(findings, Path.GetFileName(path), assemblyBytes, false);

        dto.ThreatFamilies.Should().NotBeNullOrEmpty();
        dto.ThreatFamilies!.Should().Contain(match => match.FamilyId == expectedFamilyId);
        dto.Disposition.Should().NotBeNull();
        dto.Disposition!.Classification.Should().Be("KnownThreat");
        var findingIds = dto.Findings.Select(finding => finding.Id).ToHashSet(StringComparer.Ordinal);
        dto.ThreatFamilies.SelectMany(match => match.RelatedFindingIds)
            .Should().OnlyContain(id => findingIds.Contains(id));

        WriteThreatFamilyLog(filename, dto.ThreatFamilies!, dto.Findings);
    }

    [SkippableFact]
    public void Scan_NoPolice_LinksFamilyToStagedLaunchAndExposesLaunchAttributes()
    {
        var path = GetSamplePath("NoPolice.dll.di");
        var assemblyBytes = File.ReadAllBytes(path);
        var scanner = new AssemblyScanner(RuleFactory.CreateDefaultRules());

        var findings = scanner.Scan(path).ToList();
        var dto = ScanResultMapper.ToDto(findings, Path.GetFileName(path), assemblyBytes, false);

        var family = dto.ThreatFamilies!.Single(match => match.FamilyId == "family-webdownload-stage-exec-v3");
        var linkedFindings = dto.Findings.Where(finding => family.RelatedFindingIds.Contains(finding.Id!)).ToList();
        var launch = linkedFindings.Single(finding => finding.RuleId == "ProcessStartRule");

        launch.Attributes.Should().NotBeNull();
        launch.Attributes!.Target.Should().Be("powershell.exe");
        launch.Attributes.TargetKind.Should().Be(nameof(FindingTargetKind.Script));
        launch.Attributes.Indicators.Should().Contain("WindowStyle=Hidden");
    }

    [SkippableFact]
    public void Scan_UniverseLibDisguisedDownloader_ShouldRetainStagedExecutionEvidence()
    {
        var path = GetSamplePath("UniverseLib.Mono.dll.di");
        var findings = new AssemblyScanner(RuleFactory.CreateDefaultRules()).Scan(path).ToList();
        var dto = ScanResultMapper.ToDto(findings, Path.GetFileName(path), File.ReadAllBytes(path), false);

        dto.Input.Sha256Hash.Should().Be("2c754bcd9532ea2d2b75a37d456cb36e97ae341eb388dd29805a081174de83cb");
        findings.Should().Contain(finding => finding.RuleId == "ProcessStartRule" &&
            finding.Severity == Severity.Critical && finding.Location == "ByteArrayTypeInfoMembership.Awake:62" &&
            finding.Description.Contains("Staged loader chain", StringComparison.Ordinal));
        dto.Disposition!.Classification.Should().Be("Suspicious");
        dto.Disposition.BlockingRecommended.Should().BeTrue();
        dto.AnalysisCompleteness.IsComplete.Should().BeTrue();
        dto.ThreatFamilies.Should().BeNullOrEmpty("this downloader has no confirmed family attribution yet");
    }

    [SkippableFact]
    public void Scan_RandomSkins_ShouldRetainBehaviorEvidenceWithoutItsKnownHash()
    {
        var path = GetSamplePath("RandomSkins.dll.di");
        var scanner = new AssemblyScanner(RuleFactory.CreateDefaultRules());
        var findings = scanner.Scan(path).ToList();
        var familyMatches = new ThreatFamilyClassifier().Classify(findings, sha256Hash: null);
        var variantDisposition = new ThreatDispositionClassifier().Classify(findings, familyMatches);
        var behaviorOnly = new ThreatDispositionClassifier().Classify(findings, threatFamilies: null);

        findings.Should().Contain(finding =>
            finding.RuleId == "CoordinatedPayloadDeliveryRule" &&
            finding.Description.Contains("same staged path", StringComparison.Ordinal));
        familyMatches.Should().ContainSingle(match =>
            match.FamilyId == "family-webdownload-stage-exec-v3" &&
            match.VariantId == "webdownload-staged-exe-direct-launch" &&
            !match.ExactHashMatch);
        variantDisposition.Classification.Should().Be(ThreatDispositionClassification.KnownThreat);
        behaviorOnly.Classification.Should().Be(ThreatDispositionClassification.Suspicious);
        behaviorOnly.BlockingRecommended.Should().BeTrue();
    }

    [SkippableTheory]
    [InlineData("AASC.dll.di")]
    [InlineData("BetterSwimming.dll.di")]
    [InlineData("FortnitePirateToken.dll.di")]
    [InlineData("MinigunMod.dll.di")]
    [InlineData("NoSharedMoney.dll.di")]
    public void Scan_InlineBase64StagerSample_ShouldMatchFamilyFromEmbeddedPayloadBehaviorWithoutItsKnownHash(
        string filename)
    {
        var path = GetSamplePath(filename);
        var scanner = new AssemblyScanner(RuleFactory.CreateDefaultRules());
        var findings = scanner.Scan(path).ToList();
        var familyMatches = new ThreatFamilyClassifier().Classify(findings, sha256Hash: null);
        var disposition = new ThreatDispositionClassifier().Classify(findings, familyMatches);

        findings.Should().Contain(finding =>
            finding.RuleId == "CoordinatedPayloadDeliveryRule" &&
            finding.Location.StartsWith("Inline payload 'inline base64 literal'", StringComparison.Ordinal) &&
            finding.Description.Contains("same staged path", StringComparison.Ordinal));
        familyMatches.Should().Contain(match =>
            match.FamilyId == "family-webdownload-stage-exec-v3" &&
            match.VariantId == "webdownload-staged-exe-direct-launch" &&
            !match.ExactHashMatch);
        disposition.Classification.Should().Be(ThreatDispositionClassification.KnownThreat);
        disposition.BlockingRecommended.Should().BeTrue();
    }

    [SkippableFact]
    public void Scan_SolanaDeadDropReflectiveScriptLauncher_ShouldMatchFamilyWithoutItsKnownHash()
    {
        var path = GetSamplePath("BetterWalkersHotScenes.dll.di");
        var findings = new AssemblyScanner(RuleFactory.CreateDefaultRules()).Scan(path).ToList();
        var familyMatches = new ThreatFamilyClassifier().Classify(findings, sha256Hash: null);
        var disposition = new ThreatDispositionClassifier().Classify(findings, familyMatches);

        findings.Should().Contain(finding =>
            finding.RuleId == "CoordinatedPayloadDeliveryRule" &&
            finding.Description.Contains("reflectively constructed", StringComparison.Ordinal) &&
            finding.CodeSnippet.Contains("powershell.exe", StringComparison.Ordinal) &&
            finding.CodeSnippet.Contains("blockchain dead-drop", StringComparison.Ordinal));
        findings.Should().Contain(finding =>
            finding.RuleId == "EncodedStringLiteralRule" &&
            finding.Description.Contains("System.Diagnostics.ProcessStartInfo", StringComparison.Ordinal));
        familyMatches.Should().Contain(match =>
            match.FamilyId == "family-webdownload-stage-exec-v3" &&
            match.VariantId == "webdownload-temp-script-reflective-hidden-launch" &&
            !match.ExactHashMatch);
        disposition.Classification.Should().Be(ThreatDispositionClassification.KnownThreat);
        disposition.BlockingRecommended.Should().BeTrue();
    }

    [SkippableTheory]
    [InlineData(@"malware-suspicious-with-findings\RexonV5Menu.dll.di")]
    public void Scan_QuarantineSampleAwaitingBehaviorModel_ShouldRetainFindingsWithoutFamily(string filename)
    {
        var path = GetSamplePath(filename);
        var assemblyBytes = File.ReadAllBytes(path);
        var scanner = new AssemblyScanner(RuleFactory.CreateDefaultRules());

        var findings = scanner.Scan(path).ToList();
        var dto = ScanResultMapper.ToDto(findings, Path.GetFileName(path), assemblyBytes, false);

        dto.Findings.Should().NotBeEmpty();
        dto.ThreatFamilies.Should().BeNullOrEmpty();
        dto.Disposition.Should().NotBeNull();
        dto.Disposition!.Classification.Should().NotBe("KnownThreat");
    }

    [SkippableTheory]
    [InlineData("DynamicOrders.dll.di", "webdownload-temp-ps1-hidden-powershell")]
    [InlineData("LongLastingFertilizer.dll.di", "webdownload-temp-ps1-hidden-powershell")]
    [InlineData("MoreTrees.dll.di", "webdownload-temp-batch-hidden-cmd")]
    [InlineData("MelonLoaderMod55.dll.di", "webdownload-temp-exe-direct-launch")]
    [InlineData("StorageHub.dll.di", "webdownload-temp-ps1-hidden-powershell")]
    public void Scan_QuarantineSample_ShouldEmitExpectedThreatVariant(string filename, string expectedVariantId)
    {
        var path = GetSamplePath(filename);
        var assemblyBytes = File.ReadAllBytes(path);
        var scanner = new AssemblyScanner(RuleFactory.CreateDefaultRules());

        var findings = scanner.Scan(path).ToList();
        var dto = ScanResultMapper.ToDto(findings, Path.GetFileName(path), assemblyBytes, false);

        dto.ThreatFamilies.Should().NotBeNullOrEmpty();
        var mappedVariant = dto.ThreatFamilies!.FirstOrDefault(match =>
            match.FamilyId == "family-webdownload-stage-exec-v3" &&
            match.VariantId == expectedVariantId);

        if (mappedVariant == null)
        {
            dto.ThreatFamilies.Should().Contain(match =>
                    match.FamilyId == "family-webdownload-stage-exec-v3" &&
                    match.ExactHashMatch,
                "an exact known-sample match may take precedence in the production result");

            var behaviorMatches = new ThreatFamilyClassifier().Classify(findings, sha256Hash: null);
            behaviorMatches.Should().Contain(match =>
                    match.FamilyId == "family-webdownload-stage-exec-v3" &&
                    match.VariantId == expectedVariantId &&
                    !match.ExactHashMatch,
                "the sample should retain its behavior-based variant when exact-hash evidence is unavailable");
        }

        WriteThreatFamilyLog(filename, dto.ThreatFamilies!, dto.Findings);
    }

    [SkippableTheory]
    [InlineData(@"malware-suspicious-with-findings\iiModdedV5.dll.di")]
    [InlineData(@"malware-suspicious-with-findings\XZRAV1.dll.di")]
    public void Scan_DynamicLoaderHiddenSystemProcessQuarantineSample_ShouldEmitV2ThreatFamily(string filename)
    {
        var path = GetSamplePath(filename);
        var assemblyBytes = File.ReadAllBytes(path);
        var scanner = new AssemblyScanner(RuleFactory.CreateDefaultRules());

        var findings = scanner.Scan(path).ToList();
        var dto = ScanResultMapper.ToDto(findings, Path.GetFileName(path), assemblyBytes, false);

        dto.ThreatFamilies.Should().NotBeNullOrEmpty();
        dto.ThreatFamilies!.Should().Contain(match =>
            match.FamilyId == "family-dynamic-assembly-reflection-loader-v2" &&
            match.VariantId == "dynamic-code-loader-hidden-system-process" &&
            match.ExactHashMatch == false);
        dto.Disposition.Should().NotBeNull();
        dto.Disposition!.Classification.Should().Be("KnownThreat");

        WriteThreatFamilyLog(filename, dto.ThreatFamilies!, dto.Findings);
    }

    [SkippableFact]
    public void Scan_ExactDuplicateSamples_ShouldShareBehaviorFamilyMatchWithoutHashShortcut()
    {
        var scanner = new AssemblyScanner(RuleFactory.CreateDefaultRules());

        var realRadioPath = GetSamplePath("RealRadio.dll.di");
        var s1ApiPath = GetSamplePath("S1API.Il2Cpp.MelonLoader.dll.di");

        var realRadioDto = ScanResultMapper.ToDto(scanner.Scan(realRadioPath).ToList(), Path.GetFileName(realRadioPath), File.ReadAllBytes(realRadioPath), false);
        var s1ApiDto = ScanResultMapper.ToDto(scanner.Scan(s1ApiPath).ToList(), Path.GetFileName(s1ApiPath), File.ReadAllBytes(s1ApiPath), false);

        realRadioDto.Input.Sha256Hash.Should().Be(s1ApiDto.Input.Sha256Hash);
        realRadioDto.ThreatFamilies.Should().NotBeNullOrEmpty();
        s1ApiDto.ThreatFamilies.Should().NotBeNullOrEmpty();
        realRadioDto.Disposition.Should().NotBeNull();
        s1ApiDto.Disposition.Should().NotBeNull();
        realRadioDto.Disposition!.Classification.Should().Be("KnownThreat");
        s1ApiDto.Disposition!.Classification.Should().Be("KnownThreat");
        realRadioDto.ThreatFamilies!.First().FamilyId.Should().Be("family-resource-shell32-tempcmd-v2");
        s1ApiDto.ThreatFamilies!.First().FamilyId.Should().Be("family-resource-shell32-tempcmd-v2");
        realRadioDto.ThreatFamilies!.First().ExactHashMatch.Should().BeFalse();
        s1ApiDto.ThreatFamilies!.First().ExactHashMatch.Should().BeFalse();

        WriteThreatFamilyLog("RealRadio.dll.di", realRadioDto.ThreatFamilies!, realRadioDto.Findings);
        WriteThreatFamilyLog("S1API.Il2Cpp.MelonLoader.dll.di", s1ApiDto.ThreatFamilies!, s1ApiDto.Findings);
    }

    [SkippableFact]
    public void Scan_NeedolinPlayMakerXPair_ShouldIdentifyMaliciousCompanionAssembly()
    {
        var scanner = new AssemblyScanner(RuleFactory.CreateDefaultRules());

        var needolinPath = GetSamplePath("NeedolinSilkRegeneration.dll.di");
        var playMakerXPath = GetSamplePath("PlayMakerX.dll.di");

        var needolinDto = ScanResultMapper.ToDto(scanner.Scan(needolinPath).ToList(), Path.GetFileName(needolinPath), File.ReadAllBytes(needolinPath), false);
        var playMakerXDto = ScanResultMapper.ToDto(scanner.Scan(playMakerXPath).ToList(), Path.GetFileName(playMakerXPath), File.ReadAllBytes(playMakerXPath), false);

        needolinDto.Assembly.Should().NotBeNull();
        needolinDto.Assembly!.ReferencedAssemblies.Should().Contain("PlayMakerX");
        needolinDto.Findings.Should().BeEmpty("the wrapper assembly has no retained malicious behavior on its own");
        needolinDto.Disposition.Should().NotBeNull();
        needolinDto.Disposition!.Classification.Should().Be("Clean");

        playMakerXDto.ThreatFamilies.Should().NotBeNullOrEmpty();
        playMakerXDto.ThreatFamilies!.Should().Contain(match =>
            match.FamilyId == "family-powershell-iwr-dlbat-v1" &&
            match.ExactHashMatch == false);
        playMakerXDto.Disposition.Should().NotBeNull();
        playMakerXDto.Disposition!.Classification.Should().Be("KnownThreat");

        WriteThreatFamilyLog("NeedolinSilkRegeneration.dll.di", needolinDto.ThreatFamilies ?? [], needolinDto.Findings);
        WriteThreatFamilyLog("PlayMakerX.dll.di", playMakerXDto.ThreatFamilies!, playMakerXDto.Findings);
    }

    [SkippableFact]
    public void Scan_AllTopLevelQuarantineSamples_AreTrackedByThreatFamilyTests()
    {
        var actualSamples = GetTopLevelQuarantineSampleNames();

        actualSamples.Should().BeEquivalentTo(TrackedQuarantineSamples,
            "every top-level quarantine assembly should be covered by the threat-family quarantine suite");
    }

    [SkippableFact]
    public void Scan_RecursiveQuarantineSamplesWithBehaviorEvidence_ShouldNotClassifyAsClean()
    {
        Skip.If(_quarantineFolder == null, "QUARANTINE folder not found. This test requires malware samples which are not available in CI.");

        var samplePaths = GetRecursiveQuarantineSamplePaths();
        samplePaths.Should().NotBeEmpty("recursive quarantine corpus should contain malware samples");

        var scanner = new AssemblyScanner(RuleFactory.CreateDefaultRules());
        var failures = new List<string>();

        foreach (var path in samplePaths)
        {
            var relativePath = Path.GetRelativePath(_quarantineFolder!, path);
            var fixtureKey = relativePath.Replace(Path.DirectorySeparatorChar, '\\');
            if (RecursiveSamplesAwaitingBehaviorModel.Contains(fixtureKey) ||
                RecursiveNonMaliciousPackageCompanions.Contains(fixtureKey))
            {
                continue;
            }

            var assemblyBytes = File.ReadAllBytes(path);
            var findings = scanner.Scan(path).ToList();
            var dto = ScanResultMapper.ToDto(findings, Path.GetFileName(path), assemblyBytes, false);
            var classification = dto.Disposition?.Classification ?? "<missing>";
            var familyIds = dto.ThreatFamilies?.Select(match => match.FamilyId).ToList() ?? [];

            _output.WriteLine(
                $"{relativePath} => Disposition={classification}, ThreatFamilies={(familyIds.Count == 0 ? "None" : string.Join(", ", familyIds))}, Findings={findings.Count}");

            bool hasAcceptableDisposition =
                string.Equals(classification, "KnownThreat", StringComparison.Ordinal) ||
                string.Equals(classification, "Suspicious", StringComparison.Ordinal);
            if (!hasAcceptableDisposition || findings.Count == 0)
            {
                var findingSummary = string.Join(", ", findings.Select(finding =>
                    $"{finding.RuleId}:{finding.Severity}:{finding.Description}"));
                failures.Add(
                    $"{relativePath} => Disposition={classification}, ThreatFamilies={(familyIds.Count == 0 ? "None" : string.Join(", ", familyIds))}, Findings={findings.Count} [{findingSummary}]");
                continue;
            }

        }

        failures.Should().BeEmpty(
            "every modeled quarantine behavior should retain findings and classify as KnownThreat or Suspicious, never Clean");
    }

    [SkippableFact]
    public void Scan_NewSubFolderQuarantineSamples_ShouldNotUseExactHashMatches()
    {
        Skip.If(_quarantineFolder == null, "QUARANTINE folder not found. This test requires malware samples which are not available in CI.");

        var samplePaths = GetRecursiveQuarantineSamplePaths()
            .Where(path => NewQuarantineSubFolders.Any(folder =>
                Path.GetRelativePath(_quarantineFolder!, path).StartsWith(folder + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)))
            .ToList();
        samplePaths.Should().NotBeEmpty("new quarantine sub-folders should contain samples");

        var scanner = new AssemblyScanner(RuleFactory.CreateDefaultRules());
        var exactHashMatches = new List<string>();

        foreach (var path in samplePaths)
        {
            var relativePath = Path.GetRelativePath(_quarantineFolder!, path);
            var assemblyBytes = File.ReadAllBytes(path);
            var findings = scanner.Scan(path).ToList();
            var dto = ScanResultMapper.ToDto(findings, Path.GetFileName(path), assemblyBytes, false);

            if (dto.ThreatFamilies?.Any(match => match.ExactHashMatch) == true)
            {
                exactHashMatches.Add(relativePath);
            }
        }

        exactHashMatches.Should().BeEmpty("new quarantine sub-folder samples must prove behavior before exact hashes are promoted");
    }

    private void WriteThreatFamilyLog(string filename, IReadOnlyList<ThreatFamilyDto> families, IReadOnlyList<FindingDto> findings)
    {
        var builder = new StringBuilder();
        builder.AppendLine($"Sample: {filename}");
        builder.AppendLine($"Threat family matches: {families.Count}");

        foreach (var family in families)
        {
            builder.AppendLine($"- FamilyId: {family.FamilyId}");
            builder.AppendLine($"  DisplayName: {family.DisplayName}");
            builder.AppendLine($"  VariantId: {family.VariantId}");
            builder.AppendLine($"  MatchKind: {family.MatchKind}");
            builder.AppendLine($"  Confidence: {family.Confidence:P0}");
            builder.AppendLine($"  ExactHashMatch: {family.ExactHashMatch}");

            if (family.MatchedRules.Count > 0)
            {
                builder.AppendLine($"  MatchedRules: {string.Join(", ", family.MatchedRules)}");
            }

            if (family.AdvisorySlugs.Count > 0)
            {
                builder.AppendLine($"  AdvisorySlugs: {string.Join(", ", family.AdvisorySlugs)}");
            }

            if (family.Evidence.Count > 0)
            {
                builder.AppendLine("  Evidence:");
                foreach (var evidence in family.Evidence)
                {
                    builder.AppendLine($"    - {evidence.Kind}: {evidence.Value}");
                }
            }
        }

        if (findings.Count > 0)
        {
            builder.AppendLine("Findings:");
            foreach (var finding in findings.OrderByDescending(f => f.Severity).ThenBy(f => f.RuleId).ThenBy(f => f.Location))
            {
                builder.AppendLine($"- [{finding.Severity}] {finding.RuleId} @ {finding.Location}");
                builder.AppendLine($"  {finding.Description}");
            }
        }

        _output.WriteLine(builder.ToString().TrimEnd());
    }

    private string GetSamplePath(string filename)
    {
        Skip.If(_quarantineFolder == null, "QUARANTINE folder not found. This test requires malware samples which are not available in CI.");

        var path = Path.Combine(_quarantineFolder!, filename.Replace('\\', Path.DirectorySeparatorChar));
        Skip.IfNot(File.Exists(path), $"Sample {filename} not found in QUARANTINE folder.");
        return path;
    }

    private IReadOnlyList<string> GetTopLevelQuarantineSampleNames()
    {
        Skip.If(_quarantineFolder == null,
            "QUARANTINE folder not found. This test requires malware samples which are not available in CI.");

        return Directory
            .EnumerateFiles(_quarantineFolder!, "*", SearchOption.TopDirectoryOnly)
            .Where(path =>
                path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".dll.di", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".exe.di", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".winmd", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".winmd.di", StringComparison.OrdinalIgnoreCase))
            .Select(Path.GetFileName)
            .Where(name => !string.IsNullOrWhiteSpace(name))
            .Select(name => name!)
            .OrderBy(name => name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private IReadOnlyList<string> GetRecursiveQuarantineSamplePaths()
    {
        Skip.If(_quarantineFolder == null,
            "QUARANTINE folder not found. This test requires malware samples which are not available in CI.");

        return Directory
            .EnumerateFiles(_quarantineFolder!, "*", SearchOption.AllDirectories)
            .Where(path =>
                path.EndsWith(".dll.di", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".exe.di", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".winmd.di", StringComparison.OrdinalIgnoreCase))
            .OrderBy(path => path, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static string? FindQuarantineFolder()
    {
        var currentDir = Directory.GetCurrentDirectory();

        while (currentDir != null)
        {
            var quarantinePath = Path.Combine(currentDir, "QUARANTINE");
            if (Directory.Exists(quarantinePath))
            {
                return quarantinePath;
            }

            var mlvScanCorePath = Path.Combine(currentDir, "MLVScan.Core", "QUARANTINE");
            if (Directory.Exists(mlvScanCorePath))
            {
                return mlvScanCorePath;
            }

            currentDir = Directory.GetParent(currentDir)?.FullName;
        }

        return null;
    }
}
