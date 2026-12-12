using FluentAssertions;
using MLVScan.Core.Tests.TestUtilities;
using Xunit;

namespace MLVScan.Core.Tests.Unit.Corpus;

public class CorpusScansTests
{
    [Fact]
    public void Prepare_SharesOnlyTheSamePathWithinOneFixture()
    {
        using var folder = new TemporaryDirectory();
        var nested = Directory.CreateDirectory(Path.Combine(folder.RootPath, "nested"));
        var first = Path.Combine(folder.RootPath, "Sample.dll");
        var second = Path.Combine(nested.FullName, "Sample.dll");
        using var clean = TestAssemblyBuilder.Create("Empty").Build();
        using var flagged = TestAssemblyBuilder.Create("Launch")
            .AddType("Example").AddMethod("Run")
            .EmitString("calc.exe").EmitCall("System.Diagnostics.Process", "Start")
            .EndMethod().EndType().Build();
        clean.Write(first);
        flagged.Write(second);

        var scans = new CorpusScans();
        scans.Prepare([first, second]);
        var original = scans.Get(first);
        original.Should().BeEmpty();
        scans.Get(second).Should().Contain(f => f.RuleId == "ProcessStartRule");
        scans.Get(Path.Combine(nested.FullName, "..", "Sample.dll")).Should().BeSameAs(original);

        File.Copy(second, first, overwrite: true);
        new CorpusScans().Get(first).Should().Contain(f => f.RuleId == "ProcessStartRule");
    }
}
