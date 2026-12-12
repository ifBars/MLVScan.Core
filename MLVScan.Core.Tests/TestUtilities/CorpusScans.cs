using System.Collections.Concurrent;
using MLVScan.Models;
using MLVScan.Services;

namespace MLVScan.Core.Tests.TestUtilities;

/// <summary>
/// One xUnit class fixture per corpus. Only default, read-only scans can share findings.
/// Resolver-specific tests and benchmark passes must use their own scanners.
/// </summary>
public sealed class CorpusScans
{
    // xUnit can run the two integration classes and benchmark together. Give all
    // three batches one worker budget, leaving room for the other test classes.
    private static readonly TaskScheduler BatchScheduler = new ConcurrentExclusiveSchedulerPair(
        TaskScheduler.Default, Math.Clamp(Environment.ProcessorCount - 2, 1, 8)).ConcurrentScheduler;

    private readonly ConcurrentDictionary<string, IReadOnlyList<ScanFinding>> _findings = new();

    internal IReadOnlyList<ScanFinding> Get(string path) =>
        _findings.GetOrAdd(Path.GetFullPath(path), static file =>
            new AssemblyScanner(RuleFactory.CreateDefaultRules()).Scan(file).ToList().AsReadOnly());

    internal void Prepare(IEnumerable<string> paths)
    {
        var remaining = paths.Select(Path.GetFullPath).Where(path => !_findings.ContainsKey(path)).ToArray();
        ForEach(remaining, (path, _) => Get(path));
    }

    // Start large inputs early. Dynamic partitioning keeps a single slow file from
    // holding up a whole slice of the corpus. Output and assertions stay in path order.
    internal static void ForEach(IReadOnlyList<string> paths, Action<string, int> scan)
    {
        var ordered = Enumerable.Range(0, paths.Count)
            .OrderByDescending(i => new FileInfo(paths[i]).Length)
            .ToArray();
        Parallel.ForEach(Partitioner.Create(ordered, loadBalance: true),
            new ParallelOptions { TaskScheduler = BatchScheduler }, i => scan(paths[i], i));
    }
}
