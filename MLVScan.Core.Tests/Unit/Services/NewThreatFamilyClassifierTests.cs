using FluentAssertions;
using MLVScan.Models;
using MLVScan.Models.ThreatIntel;
using MLVScan.Services.ThreatIntel;
using Xunit;

namespace MLVScan.Core.Tests.Unit.Services;

public class NewThreatFamilyClassifierTests
{
    [Fact]
    public void Classify_ArchiveAutorunHiddenLaunch_ReturnsPawnsBehaviorFamily()
    {
        var findings = new[]
        {
            Finding(
                "CoordinatedPayloadDeliveryRule",
                "Detected coordinated archive payload delivery to a user-profile location, Windows autorun persistence, and hidden executable launch across sibling methods."),
            Finding("DataInfiltrationRule", "Suspicious payload URL is passed to a local download helper."),
            Finding("RegistryRule", "Detected Windows Registry write operation."),
            Finding(
                "ProcessStartRule",
                "Arguments: --hidden [Evasion: CreateNoWindow=true, WindowStyle=Hidden]")
        };

        var matches = new ThreatFamilyClassifier().Classify(findings, sha256Hash: null);

        matches.Should().ContainSingle(match =>
            match.FamilyId == "family-pawns-app-dropper-v1" &&
            match.VariantId == "archive-userprofile-runkey-hidden-launch" &&
            match.MatchKind == ThreatMatchKind.BehaviorVariant &&
            !match.ExactHashMatch);
    }

    [Fact]
    public void Classify_ReflectiveHiddenScriptLaunch_ReturnsWebDownloadVariant()
    {
        var findings = new[]
        {
            Finding(
                "CoordinatedPayloadDeliveryRule",
                "Detected a downloaded script staged in TEMP and launched through a reflectively constructed hidden process.")
        };

        var matches = new ThreatFamilyClassifier().Classify(findings, sha256Hash: null);

        matches.Should().ContainSingle(match =>
            match.FamilyId == "family-webdownload-stage-exec-v3" &&
            match.VariantId == "webdownload-temp-script-reflective-hidden-launch" &&
            match.MatchKind == ThreatMatchKind.BehaviorVariant);
    }

    [Fact]
    public void Classify_ArchiveUpdaterWithoutAutorun_DoesNotReturnPawnsFamily()
    {
        var findings = new[]
        {
            Finding("DataInfiltrationRule", "Downloaded update.zip from a release endpoint."),
            Finding("ProcessStartRule", "Target: updater.exe. CreateNoWindow=true")
        };

        var matches = new ThreatFamilyClassifier().Classify(findings, sha256Hash: null);

        matches.Should().NotContain(match => match.FamilyId == "family-pawns-app-dropper-v1");
    }

    [Fact]
    public void Classify_EvmResolvedConcealedJavaStager_ReturnsBehaviorFamily()
    {
        var findings = new[]
        {
            Finding(
                "CoordinatedPayloadDeliveryRule",
                "Detected coordinated blockchain-resolved Java archive stager: EVM RPC service discovery, fixed-key string decoding, JAR staging, and hidden or elevated Java execution."),
            Finding(
                "EncodedStringPipelineRule",
                "Detected fixed-key byte-array XOR string reconstruction concealing network indicators."),
            Finding("EmbeddedArchivePayloadRule", "Detected embedded ZIP/JAR archive payload."),
            Finding("DataExfiltrationRule", "Detected transformed host data sent to a runtime-computed endpoint."),
            Finding("ProcessStartRule", "UseShellExecute=true, WindowStyle=Hidden")
        };

        var matches = new ThreatFamilyClassifier().Classify(findings, sha256Hash: null);

        matches.Should().ContainSingle(match =>
            match.FamilyId == "family-blockchain-java-stager-v1" &&
            match.VariantId == "evm-resolved-jar-runas" &&
            match.MatchKind == ThreatMatchKind.BehaviorVariant &&
            !match.ExactHashMatch);
    }

    [Fact]
    public void Classify_OrdinaryRpcJavaClient_DoesNotReturnBlockchainJavaFamily()
    {
        var findings = new[]
        {
            Finding("ProcessStartRule", "Target: java.exe. Arguments: -cp client.jar"),
            Finding("DataInfiltrationRule", "Read-only network operation to API endpoint.")
        };

        var matches = new ThreatFamilyClassifier().Classify(findings, sha256Hash: null);

        matches.Should().NotContain(match => match.FamilyId == "family-blockchain-java-stager-v1");
    }

    [Fact]
    public void Classify_RemoteTextHiddenShellExecution_ReturnsBehaviorFamily()
    {
        var findings = new[]
        {
            Finding(
                "CoordinatedPayloadDeliveryRule",
                "Detected remote text retrieval transformed into a runtime-computed hidden shell command in the same method."),
            Finding(
                "ProcessStartRule",
                "Target: \"powershell.exe\". Arguments: <dynamic via Replace> [Evasion: CreateNoWindow=true]")
        };

        var matches = new ThreatFamilyClassifier().Classify(findings, sha256Hash: null);

        matches.Should().ContainSingle(match =>
            match.FamilyId == "family-remote-text-shell-exec-v1" &&
            match.VariantId == "remote-text-hidden-shell-command" &&
            match.MatchKind == ThreatMatchKind.BehaviorVariant &&
            !match.ExactHashMatch);
    }

    [Fact]
    public void Classify_RemoteTextFragmentedDynamicShellTarget_ReturnsBehaviorFamily()
    {
        var findings = new[]
        {
            Finding(
                "CoordinatedPayloadDeliveryRule",
                "Detected remote text retrieval transformed into a runtime-computed hidden shell command in the same method."),
            Finding(
                "ProcessStartRule",
                "Target: <dynamic via Dup>. Arguments: <unknown/no-arguments> [Evasion: CreateNoWindow=true]")
        };

        var matches = new ThreatFamilyClassifier().Classify(findings, sha256Hash: null);

        matches.Should().ContainSingle(match =>
            match.FamilyId == "family-remote-text-shell-exec-v1" &&
            match.VariantId == "remote-text-hidden-shell-command" &&
            match.MatchKind == ThreatMatchKind.BehaviorVariant &&
            !match.ExactHashMatch);
    }

    [Theory]
    [InlineData("Target: \"schtasks.exe\". Arguments: /Create /TN \"Check\" /TR \"cmd.exe /c \\\"<arg 0>\\\"\" /SC ONCE /ST 00:00 /RU SYSTEM /RL HIGHEST /F [Evasion: CreateNoWindow=true, WindowStyle=Hidden]")]
    [InlineData("Target: \"C:\\Windows\\System32\\schtasks.exe\". Arguments: -create -tn Check -tr <arg 0> -sc onlogon -ru \"NT AUTHORITY\\SYSTEM\" [Evasion: CreateNoWindow=true, WindowStyle=Hidden]")]
    [InlineData("Target: \"schtasks.exe\". Arguments: /Create /TN Check /TR <arg 0> /SC ONCE /RU S-1-5-18 [Evasion: CreateNoWindow=true, WindowStyle=Hidden]")]
    [InlineData("Target: \"schtasks.exe\". Arguments: /Create /TN Check /TR <arg 0> /SC ONCE /RU \"\" [Evasion: CreateNoWindow=true, WindowStyle=Hidden]")]
    [InlineData("Target: \"cmd.exe\". Arguments: /c schtasks /create /tn Check /tr <arg 0> /sc once /ru system [Evasion: CreateNoWindow=true, WindowStyle=Hidden]")]
    [InlineData("Target: \"powershell.exe\". Arguments: -Command Register-ScheduledTask -TaskName Check -Action $a -User 'SYSTEM' [Evasion: CreateNoWindow=true, WindowStyle=Hidden]")]
    public void Classify_DownloadedPayloadRunAsSystemTask_ReturnsScheduledTaskFamily(string process)
    {
        var findings = new[]
        {
            Finding("DataInfiltrationRule", "Read-only operation downloads executable or script payload from non-allowlisted domain. URL(s): https://example.invalid/start.bat"),
            Finding("ProcessStartRule", process)
        };

        var matches = new ThreatFamilyClassifier().Classify(findings, sha256Hash: null);

        matches.Should().ContainSingle(match =>
            match.FamilyId == "family-scheduled-task-system-stager-v1" &&
            match.VariantId == "webdownload-scheduled-task-system" &&
            match.MatchKind == ThreatMatchKind.BehaviorVariant);
    }

    [Theory]
    [InlineData("Read-only operation downloads executable or script payload from non-allowlisted domain. URL(s): https://example.invalid/start.bat", "Target: \"schtasks.exe\". Arguments: /Create /TN Backup /TR backup.exe /SC DAILY [Evasion: CreateNoWindow=true, WindowStyle=Hidden]")]
    [InlineData("Read-only operation downloads executable or script payload from non-allowlisted domain. URL(s): https://example.invalid/start.bat", "Target: \"schtasks.exe\". Arguments: /Create /TN SystemCheck /TR system.exe /RU SystemOperator /SC DAILY [Evasion: CreateNoWindow=true, WindowStyle=Hidden]")]
    [InlineData("Read-only operation downloads executable or script payload from non-allowlisted domain. URL(s): https://example.invalid/start.bat", "Target: \"schtasks.exe\". Arguments: /Create /TN Backup /TR backup.exe /RU SYSTEM /SC DAILY")]
    [InlineData("Read-only operation downloads executable or script payload from non-allowlisted domain. URL(s): https://example.invalid/start.bat", "Target: \"schtasks.exe\". Arguments: /Create /TN Backup /TR backup.exe /RU SYSTEM /SC DAILY [Evasion: UseShellExecute set, CreateNoWindow set, WindowStyle set]")]
    [InlineData("Read-only operation downloads executable or script payload from non-allowlisted domain. URL(s): https://example.invalid/start.bat", "Target: \"schtasks.exe\". Arguments: /Create /TN Backup /TR backup.exe /RU SYSTEM /SC DAILY [Evasion: UseShellExecute=true]")]
    [InlineData("Read-only operation downloads executable or script payload from non-allowlisted domain. URL(s): https://example.invalid/start.bat", "Target: \"schtasks.exe\". Arguments: /Run /TN SystemCheckUpdate [Evasion: CreateNoWindow=true, WindowStyle=Hidden]")]
    [InlineData("Read-only network operation to GitHub (likely legitimate - version check or resource download).", "Target: \"schtasks.exe\". Arguments: /Create /TN Backup /TR backup.exe /RU SYSTEM /SC DAILY [Evasion: CreateNoWindow=true, WindowStyle=Hidden]")]
    public void Classify_IncompleteScheduledTaskBehavior_DoesNotReturnScheduledTaskFamily(string download, string process)
    {
        var findings = new[]
        {
            Finding("DataInfiltrationRule", download),
            Finding("ProcessStartRule", process)
        };

        var matches = new ThreatFamilyClassifier().Classify(findings, sha256Hash: null);

        matches.Should().NotContain(match => match.FamilyId == "family-scheduled-task-system-stager-v1");
    }

    [Theory]
    [InlineData("4f1f3bc0028d9059939c9218dc6d975974b656f4c540ee83a51a7a39278c9c8b", "family-pawns-app-dropper-v1", "2026-09-malware-pawns-app-dropper")]
    [InlineData("9dcc2c192b1b5e8bb9e9db99e03f58a385c4aff0bd117c8b60d93ff482d67516", "family-pawns-app-dropper-v1", "2026-09-malware-pawns-app-dropper")]
    [InlineData("7b96c506a062bc7a8deb99fb8429c7b72db5a7fbe86f85b46584fc7f4e3d48f7", "family-pawns-app-dropper-v1", "2026-09-malware-pawns-app-dropper")]
    [InlineData("3a6a9292767af6c4df205c766cda0e811b8ac12a61a7e2aa5c88d08a7a8de144", "family-blockchain-java-stager-v1", "2026-09-malware-blockchain-java-stager")]
    [InlineData("fe8c78fe1bde7e5edf114f22d554d2786058e0dbf8d697123714da0484cded64", "family-remote-text-shell-exec-v1", "2026-09-malware-autobarncoopdoor")]
    [InlineData("3c36c902919538f6ffe3db0f2ce664b1ea9e3617af9a60f8d4aff80695667048", "family-scheduled-task-system-stager-v1", "2026-12-malware-legacymic-cosmos-pull-mod")]
    [InlineData("d7f81b9a8d42be9a31881614a11a1c236076664f375f0c5499ea0e1156c0aecf", "family-scheduled-task-system-stager-v1", "2026-12-malware-legacymic-cosmos-pull-mod")]
    [InlineData("57146f8b8cc10298b126ce93f75e1bbc58ab08b1b564a2b99b3cb8668c075c86", "family-scheduled-task-system-stager-v1", "2026-12-malware-legacymic-cosmos-pull-mod")]
    public void Classify_ConfirmedHash_ReturnsExactKnownThreat(
        string hash,
        string expectedFamily,
        string expectedAdvisorySlug)
    {
        var classifier = new ThreatFamilyClassifier();

        var matches = classifier.Classify([], hash);
        var disposition = new ThreatDispositionClassifier().Classify([], matches);

        matches.Should().ContainSingle(match =>
            match.FamilyId == expectedFamily &&
            match.MatchKind == ThreatMatchKind.ExactSampleHash &&
            match.ExactHashMatch &&
            match.AdvisorySlugs.Contains(expectedAdvisorySlug));
        disposition.Classification.Should().Be(ThreatDispositionClassification.KnownThreat);
    }

    private static ScanFinding Finding(string ruleId, string description)
    {
        return new ScanFinding("Test.Sample", description, Severity.High, description)
        {
            RuleId = ruleId
        };
    }
}
