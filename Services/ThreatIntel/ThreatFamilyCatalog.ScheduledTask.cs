using System.Text.RegularExpressions;
using MLVScan.Models;

namespace MLVScan.Services.ThreatIntel;

internal static partial class ThreatFamilyCatalog
{
    private const string SystemAccountPattern = @"(?:NT AUTHORITY\\+)?(?:SYSTEM|S-1-5-18)\b";

    private static readonly Regex SchtasksCreatePattern = new(
        @"\bschtasks(?:\.exe)?\b[\s\S]*[/-]create\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    // An empty /RU value also selects the SYSTEM account.
    private static readonly Regex SchtasksSystemUserPattern = new(
        @"[/-]ru\s+(?:[\\""']*" + SystemAccountPattern + @"|(?:\\?""){2}|'')",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex PowerShellSystemUserPattern = new(
        @"-User(?:Id)?\s+[\\""']*" + SystemAccountPattern,
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static ThreatFamilyDefinition CreateScheduledTaskSystemStagerFamily()
    {
        return new ThreatFamilyDefinition
        {
            FamilyId = "family-scheduled-task-system-stager-v1",
            DisplayName = "SYSTEM scheduled task payload stager",
            Summary = "Downloads a payload and uses a hidden command to register a Windows scheduled task that runs under the SYSTEM account.",
            AdvisorySlugs = ["2026-12-malware-legacymic-cosmos-pull-mod"],
            ExactSampleHashes =
            [
                "3c36c902919538f6ffe3db0f2ce664b1ea9e3617af9a60f8d4aff80695667048",
                "d7f81b9a8d42be9a31881614a11a1c236076664f375f0c5499ea0e1156c0aecf",
                // Shared embedded downloader carried by both samples
                "57146f8b8cc10298b126ce93f75e1bbc58ab08b1b564a2b99b3cb8668c075c86"
            ],
            Variants =
            [
                new ThreatFamilyVariantDefinition
                {
                    VariantId = "webdownload-scheduled-task-system",
                    DisplayName = "Web download -> hidden SYSTEM scheduled task",
                    Summary = "Downloads a payload over the network and hides the command that registers a scheduled task running as SYSTEM.",
                    Confidence = 0.97,
                    Matcher = MatchWebDownloadScheduledTaskSystem
                }
            ]
        };
    }

    private static ThreatFamilyVariantMatch? MatchWebDownloadScheduledTaskSystem(ThreatFamilyAnalysisContext context)
    {
        var task = context.Findings.FirstOrDefault(finding =>
            string.Equals(finding.RuleId, "ProcessStartRule", StringComparison.Ordinal) &&
            FindingContainsAny(finding, "CreateNoWindow=true", "WindowStyle=Hidden", "WindowStyle Hidden") &&
            RegistersSystemScheduledTask(finding.Description));
        if (task == null)
        {
            return null;
        }

        var download = context.Findings.FirstOrDefault(finding =>
            string.Equals(finding.RuleId, "DataInfiltrationRule", StringComparison.Ordinal) &&
            FindingContainsAny(
                finding,
                "executable or script payload",
                "Suspicious payload URL",
                "known malicious domain",
                "potential payload download"));
        var downloadFlow = context.FindDataFlow(DataFlowPattern.DownloadAndExecute);
        if (download == null && downloadFlow == null)
        {
            return null;
        }

        return new ThreatFamilyVariantMatch
        {
            MatchedRules = context.BuildMatchedRules(
                "ProcessStartRule",
                download != null ? "DataInfiltrationRule" : string.Empty,
                downloadFlow != null ? "DataFlowAnalysis" : string.Empty),
            Evidence =
            [
                download != null
                    ? context.CreateRuleEvidence("download", "remote payload acquisition", download)
                    : context.CreateDataFlowEvidence("download", "remote payload acquisition", downloadFlow),
                context.CreateRuleEvidence("execution", "hidden scheduled task registration under the SYSTEM account", task)
            ]
        };
    }

    private static bool RegistersSystemScheduledTask(string description) =>
        (SchtasksCreatePattern.IsMatch(description) && SchtasksSystemUserPattern.IsMatch(description)) ||
        (description.Contains("Register-ScheduledTask", StringComparison.OrdinalIgnoreCase) &&
         PowerShellSystemUserPattern.IsMatch(description));
}
