using System.Text.RegularExpressions;
using System.Xml.Linq;
using FluentAssertions;
using Xunit;

namespace MLVScan.Core.Tests.Unit;

/// <summary>
/// Guards the release notes that auto-release.yml publishes as the GitHub release body.
/// See docs/release-notes/README.md for what the notes must contain.
/// </summary>
public class ReleaseNotesTests
{
    private const int MinimumProseCharacters = 250;

    private static readonly string[] Placeholders = ["TODO", "TBD", "FIXME", "<what the release", "<consumer-visible"];

    [Fact]
    public void CurrentVersion_HasReleaseNotes()
    {
        var notes = ReadCurrentReleaseNotes(out var path);

        notes.Should().NotBeNullOrWhiteSpace($"{path} is published as the GitHub release body");
    }

    [Fact]
    public void CurrentReleaseNotes_AreWrittenForConsumers()
    {
        var notes = ReadCurrentReleaseNotes(out var path);

        foreach (var placeholder in Placeholders)
        {
            notes.Should().NotContain(placeholder, $"{path} must not contain template placeholders");
        }

        notes.Should().NotContain("## What's Changed",
            $"{path} must summarize consumer-visible changes, not paste GitHub's auto-generated PR list");

        ProseCharacterCount(notes).Should().BeGreaterThanOrEqualTo(MinimumProseCharacters,
            $"{path} needs an opening paragraph and bullets describing the changes, not just a changelog link");
    }

    [Fact]
    public void CurrentReleaseNotes_StateSchemaVersion()
    {
        var notes = ReadCurrentReleaseNotes(out var path);

        notes.Should().Contain(MLVScanVersions.SchemaVersion,
            $"{path} must state the scan-result schema version (new or unchanged)");
    }

    private static int ProseCharacterCount(string notes)
    {
        var withoutLinks = Regex.Replace(notes, @"\[([^\]]*)\]\([^)]*\)", "$1");
        withoutLinks = Regex.Replace(withoutLinks, @"https?://\S+", string.Empty);
        withoutLinks = Regex.Replace(withoutLinks, @"(?i)full changelog", string.Empty);

        return withoutLinks
            .Split('\n')
            .Select(line => line.Trim())
            .Where(line => line.Length > 0 && !line.StartsWith('#'))
            .Sum(line => line.Length);
    }

    private static string ReadCurrentReleaseNotes(out string path)
    {
        var propsPath = FindRepositoryFile("Directory.Build.props");
        var version = XDocument.Load(propsPath)
            .Root?
            .Elements("PropertyGroup")
            .Elements("Version")
            .Select(element => element.Value.Trim())
            .FirstOrDefault();

        version.Should().NotBeNullOrWhiteSpace();

        var repoRoot = Path.GetDirectoryName(propsPath)!;
        path = Path.Combine("docs", "release-notes", $"v{version}.md");
        var fullPath = Path.Combine(repoRoot, path);

        File.Exists(fullPath).Should().BeTrue(
            $"every version bump needs {path}; see docs/release-notes/README.md");

        return File.ReadAllText(fullPath).Replace("\r\n", "\n");
    }

    private static string FindRepositoryFile(string fileName)
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);

        while (directory is not null)
        {
            var candidate = Path.Combine(directory.FullName, fileName);
            if (File.Exists(candidate))
            {
                return candidate;
            }

            directory = directory.Parent;
        }

        throw new FileNotFoundException($"Could not find {fileName} from {AppContext.BaseDirectory}.");
    }
}
