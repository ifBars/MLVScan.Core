# Release notes

Every MLVScan.Core release publishes its GitHub release description from
`docs/release-notes/v<version>.md`. `<version>` is the `<Version>` in `Directory.Build.props`.

This is enforced in two places:

- `ReleaseNotesTests` fails the test suite when the notes file for the current version is
  missing, too short, contains placeholders, or is only an auto-generated PR list or a compare link.
- `auto-release.yml` runs that test before packing and uses the file as the release body. GitHub's
  auto-generated notes are turned off.

Write the notes in the same change that bumps the version.

## What to write

Readers are consumers of the NuGet and npm packages: the loader, API, web scanner, DevCLI and
third-party integrators. Tell them what changed for them, not which commits landed.

1. **Opening paragraph.** One or two sentences that say what the release is for.
2. **Bullets.** One per change a consumer would notice: new or changed detection (name the rule
   and the threat family ID), verdict or disposition behavior, public API, configuration,
   performance, packaging. Group them under bold labels when there are several kinds.
3. **Schema line.** Always state the scan-result schema version: either the new version and what
   changed, or `The result schema remains at X.Y.Z.`
4. **Caveats.** Limits that still apply, such as bounded analysis or what wasn't measured.
   Present performance figures as observed in testing, not guaranteed.
5. **Compare link.** `[Full changelog](https://github.com/ifBars/MLVScan.Core/compare/vPREV...vNEW)`

Base the notes on the actual diff and commit messages, not on the release commit's title. Don't
describe the release with the version bump itself ("Bump to 1.2.3", "Release 1.2.3").

## Template

```markdown
Core X.Y.Z <what the release does, in one sentence>.

- <consumer-visible change, naming the rule, family ID, or API>
- <consumer-visible change>

<caveats, if any>. The result schema remains at A.B.C.

[Full changelog](https://github.com/ifBars/MLVScan.Core/compare/vPREV...vX.Y.Z)
```

See `v1.11.0.md`, `v1.9.1.md` and `v1.11.2.md` for good examples.

## Fixing a published release

If a release body needs correcting after publication, update the file here too, then run:

```bash
gh release edit vX.Y.Z --notes-file docs/release-notes/vX.Y.Z.md
```
