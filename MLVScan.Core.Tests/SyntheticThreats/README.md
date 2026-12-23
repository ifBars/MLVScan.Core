# Synthetic threat samples

Inert C# recreations of confirmed malware behavior, written after most of the original samples were lost. They keep the
threat families under test when `QUARANTINE/` is missing or incomplete, including in CI.

These are approximations, not the original files. They were written from recorded evidence: MLVScan reports of the
originals (findings, IL excerpts, data flows, families) and assembly metadata (types, called members, strings).
Surrounding mod code, exact IL, file sizes, and hashes are not reproduced. Do not add their hashes to the threat
catalog, and do not count them as real samples when measuring detection rates. `ObfuscatedByteArrayLauncher` is the
loosest match: the original was a heavily obfuscated 6 MB assembly.

## Safety

- `SyntheticThreatCompiler` compiles each source in memory. Nothing is written to disk, loaded, or executed.
- Every URL uses the reserved `.invalid` domain, so it cannot resolve. A test enforces this.
- Payloads are placeholders: no original scripts, archives, addresses, or tokens are included.

## Samples

| Sample | Stands in for |
|---|---|
| `ArchiveRunKeyDropper` | BetterPatrols (both builds), BloodAndBanners.Core |
| `AssemblyDescriptionLauncher` | UnlimitedBatteries |
| `Base64DoubleEncodedCommand` | DealerMod |
| `Base64TempBatch` | NoDeliveryWait, WinterBackpackMod, isOPOptimizationMod, ATMUnlimitedDeposit |
| `Base64UrlDownload` | PeakUnlimted, iis_Stupid_Menu |
| `BlockchainEmbeddedJarBootstrap` | ValleyPolygamy, ValleyMorning |
| `BlockchainJavaStager` | ValleyDrone, SunriseFurrowCoach |
| `CurlPipeShell` | TwelvePlayerExpansion |
| `EmbeddedPatchLoader` | RexonV5Menu (no family: opaque in-memory assembly invoked through reflection) |
| `FakeImageResourceLoader` | GUITweaks, RemoveBlur, RemovePixelation, YAPYAPFPSCounter, ZeroDeathDrops |
| `FakeSystemBinaryDownload` | iiModdedV5 |
| `HexRemoteConfigLauncher` | MegaMenu, CopyPasteFilterHotkeys_IL2Cpp |
| `NumericReflectiveLauncher` | ExperienceMultiplier, More Revive HP, More Staff Members, PeakUnlimitedPlayers, Potomatic, SilverMod |
| `NumericSegmentedLauncher` | ScheduleIMoreNpcs, EnhancedCasino |
| `ObfuscatedByteArrayLauncher` | newauth (behavior only; the original was a heavily obfuscated 6 MB assembly) |
| `PowerShellIwrBatch` | EndlessGraffiti, FasterGrowth, PlayMakerX |
| `RemoteProfileShellCommand` | AutoBarnCoopDoor |
| `ResourceScriptReflectiveStart` | noclip |
| `ResourceShellExecuteScript` | NoMoreTrash, CustomTV_IL2CPP, RealRadio, S1API.Il2Cpp.MelonLoader |
| `WebDownloadAppDataPair` | Meowtopia |
| `WebDownloadHttpClientScript` | UnlimitedGraffiti |
| `WebDownloadLayeredFallback` | mmr_menu_1.34 |
| `WebDownloadModFolderInstaller` | KrobusCourier |
| `WebDownloadRetryHelpers` | RandomSkins |
| `WebDownloadScriptPathProbe` | DynamicOrders |
| `WebDownloadSyncBatch` | InfiniteATM |
| `WebDownloadTempBatch` | MoreTrees |
| `WebDownloadTempExecutable` | MelonLoaderMod55 (Customer Search Bar) |
| `WebDownloadTempScript` | NoPolice, RentalCars, LongLastingFertilizer, vortex_backuprtilizer, Skitching, StorageHub |

`FakeImagePayload` is the inner assembly of `FakeImageResourceLoader`; `ModLoaderStubs` holds empty base types.

## Differences from the originals

- Originals that used an extensionless URL on a known malicious domain (MoreTrees, InfiniteATM) use a `.bat` URL here.
  The known-domain list is covered by the `DataInfiltrationRule` unit tests, not by these samples.
- Expected severities are minimums taken from the recorded reports. Newer scanner versions may rate a finding higher.

## Adding a sample

Add `Samples/<Name>.cs` and a row in `SyntheticThreatFamilyTests`. Write encoded strings in readable form with a
marker, such as `"@base64:cmd.exe"`; the compiler encodes them. Markers: `dash`, `underscore`, `dash-list`, `hex`,
`base64`, `base64-twice`, `bytes`, `xor` (key `0x5A`), and `zip`. Header comments can set `// assembly: Name`,
`// resource-text: Name = text`, or `// resource-sample: Name = OtherSample`.

Take the expected family and findings from a report of the real sample, not from the recreation's own output.
