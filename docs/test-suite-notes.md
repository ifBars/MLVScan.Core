# Test suite notes

## Corpus scans run in parallel

`FalsePositiveScanTests`, `ThreatFamilyQuarantineTests` and the false-positive benchmark share a
`CorpusScans` class fixture. It scans each corpus file once, in parallel, with a fresh
`AssemblyScanner` per file, and the tests assert on the shared results. The test project uses
Server GC, and a full run can peak at several gigabytes of memory.

By default the benchmark reports parallel wall time. Set `MLVSCAN_SERIAL_BENCHMARK=1`, or build with
`EnableMlvScanProfiling=true`, to get the old serial timings with a single reused scanner.

## Scanner reuse

Hosts keep one `AssemblyScanner` for every file they scan, and the corpus tests no longer do.
`ScannerReuseTests` covers that path. It scans interleaved malicious and benign samples with one
scanner and compares each result against a fresh scan. Keep it when changing scanner or analyzer
state.

## Regex timeouts

Some rule and threat-intel regexes use a 100 ms wall-clock match timeout (`ProcessStartRule`,
`RestartScriptPattern`, `EncodedCommandEvidence`, `ThreatFamilyCatalog`). `InstructionAnalyzer`
swallows exceptions from rule dispatch, including `RegexMatchTimeoutException`. A timeout therefore
drops that finding without failing the scan or leaving a diagnostic.

Parallel corpus scanning raises CPU contention, which makes a timeout more likely. None has been
observed so far. If a corpus or quarantine test fails once and then passes on rerun, suspect a regex
timeout before nondeterministic rule logic. Rerun the test on its own first, or serially for the
benchmark, before changing detection code.
