using System.Text;
using System.Text.RegularExpressions;
using FluentAssertions;
using MLVScan.Core.Tests.TestUtilities;
using MLVScan.Models;
using MLVScan.Models.Dto;
using MLVScan.Services;
using MLVScan.Services.MachineLearning;
using Mono.Cecil;
using Mono.Cecil.Cil;
using Xunit;

namespace MLVScan.Core.Tests.Unit.Services.MachineLearning;

public class MlFeatureExtractorTests
{
    private static readonly Regex AllowedFeatureName = new(
        @"^(managed|metadata_unavailable|size:log|(nested:)?cap:[a-z_]+(:log)?|cap:(families|sensitive_ratio)|" +
        @"struct:[a-z_]+:log|str:[a-z_0-9]+:log|res:[a-z_]+(:log)?|lit:[a-z_]+:log|dec:[a-z_:0-9]+(:log)?|" +
        @"rsrc:[a-z_:]+(:log)?|nested:[a-z_:]+(:log)?|cg:[a-z_:]+(:log)?|il:[a-z_]+(:log)?|" +
        @"df:[A-Za-z_:]+(:log)?|err:[a-z_]+)$");

    [Fact]
    public void Mapper_OmitsFeaturesByDefault()
    {
        var bytes = BuildConcatenatedProcessLauncher();

        var result = ScanResultMapper.ToDto(Array.Empty<ScanFinding>(), "Fixture.dll", bytes, new ScanResultOptions());

        result.MlFeatures.Should().BeNull();
    }

    [Fact]
    public void Mapper_EmitsVersionedVectorWithFixedNamesOnly()
    {
        var bytes = BuildConcatenatedProcessLauncher();

        var result = ScanResultMapper.ToDto(Array.Empty<ScanFinding>(), "Fixture.dll", bytes,
            new ScanResultOptions { IncludeMlFeatures = true });

        result.MlFeatures.Should().NotBeNull();
        result.MlFeatures!.Version.Should().Be(MlFeatureExtractor.FeatureVersion);
        result.MlFeatures.Features.Keys.Should().OnlyContain(name => AllowedFeatureName.IsMatch(name));
        result.MlFeatures.Features.Keys.Should().NotContain(name =>
            name.Contains("Fixture") || name.Contains("Launcher") || name.Contains("rshell.exe") || name.Contains("http"));
        result.MlFeatures.Features.Keys.Should().BeInAscendingOrder(StringComparer.Ordinal);
        result.MlFeatures.Features.Keys.Should().NotContain(name => name.StartsWith("err:"));
    }

    [Fact]
    public void Extract_RecoversConcatenatedProcessNameThatLiteralsHide()
    {
        var features = MlFeatureExtractor.Extract(BuildConcatenatedProcessLauncher()).Features;

        features["managed"].Should().Be(1);
        features["lit:process_name:log"].Should().Be(0);
        features["dec:process_name:log"].Should().BeGreaterThan(0);
        features["dec:source:resolved:log"].Should().BeGreaterThan(0);
        features["cap:process"].Should().Be(1);
    }

    [Fact]
    public void Extract_MeasuresSinkReachabilityAndDepthFromLoaderEntryPoint()
    {
        var features = MlFeatureExtractor.Extract(BuildConcatenatedProcessLauncher()).Features;

        features["cg:reach:process"].Should().Be(1);
        features["cg:min_depth:process"].Should().Be(2, "the sink sits in a helper one call below OnInitializeMelon");
        features["cg:reach:network"].Should().Be(0);
        features["cg:entry_points:log"].Should().BeGreaterThan(0);
        features["il:call_ratio"].Should().BeGreaterThan(0);
    }

    [Fact]
    public void Extract_DecodesCharArrayConstruction()
    {
        var builder = TestAssemblyBuilder.Create("CharFixture");
        var module = builder.Module;
        var method = builder.AddType("Fixture.Chars").AddMethod("Build", MethodAttributes.Public | MethodAttributes.Static,
            module.TypeSystem.String).MethodDefinition;
        var il = method.Body.GetILProcessor();
        const string hidden = "cmd.exe /c start";
        il.Append(il.Create(OpCodes.Ldc_I4, hidden.Length));
        il.Append(il.Create(OpCodes.Newarr, module.TypeSystem.Char));
        for (int index = 0; index < hidden.Length; index++)
        {
            il.Append(il.Create(OpCodes.Dup));
            il.Append(il.Create(OpCodes.Ldc_I4, index));
            il.Append(il.Create(OpCodes.Ldc_I4, hidden[index]));
            il.Append(il.Create(OpCodes.Stelem_I2));
        }

        var stringCtor = new MethodReference(".ctor", module.TypeSystem.Void, module.TypeSystem.String) { HasThis = true };
        stringCtor.Parameters.Add(new ParameterDefinition(new ArrayType(module.TypeSystem.Char)));
        il.Append(il.Create(OpCodes.Newobj, stringCtor));
        il.Append(il.Create(OpCodes.Ret));

        var features = MlFeatureExtractor.Extract(ToBytes(builder)).Features;

        features["dec:source:chars:log"].Should().BeGreaterThan(0);
        features["dec:process_name:log"].Should().BeGreaterThan(0);
        features["lit:process_name:log"].Should().Be(0);
    }

    [Fact]
    public void Extract_DecodesDelimitedDecimalCommandTables()
    {
        static string Encode(string text, char separator) => string.Join(separator, text.Select(static c => ((int)c).ToString()));
        var builder = TestAssemblyBuilder.Create("TableFixture");
        builder.AddType("Fixture.Table")
            .AddMethod("Build", MethodAttributes.Public | MethodAttributes.Static, builder.Module.TypeSystem.String)
            .EmitString(Encode("System.Diagnostics.Process", '_'))
            .EmitPop()
            .EmitString(Encode("cmd.exe /c powershell -WindowStyle Hidden", '_'))
            .EndMethod();

        var features = MlFeatureExtractor.Extract(ToBytes(builder)).Features;

        features["dec:source:delimited:log"].Should().BeGreaterThan(0);
        features["dec:shell_token:log"].Should().BeGreaterThan(0);
        features["lit:shell_token:log"].Should().Be(0, "the literal heap holds only digits and separators");
    }

    [Fact]
    public void Extract_DecodesTwoLevelTableHiddenInAssemblyAttribute()
    {
        static string Encode(string text) => string.Join('-', text.Select(static c => ((int)c).ToString()));
        var builder = TestAssemblyBuilder.Create("AttributeFixture");
        var module = builder.Module;
        var ctor = new MethodReference(".ctor", module.TypeSystem.Void,
            new TypeReference("System.Reflection", "AssemblyDescriptionAttribute", module, module.TypeSystem.CoreLibrary))
        { HasThis = true };
        ctor.Parameters.Add(new ParameterDefinition(module.TypeSystem.String));
        var attribute = new CustomAttribute(ctor);
        attribute.ConstructorArguments.Add(new CustomAttributeArgument(module.TypeSystem.String,
            Encode("System.Diagnostics.Process") + "`" + Encode("powershell -WindowStyle Hidden")));
        module.Assembly.CustomAttributes.Add(attribute);

        var features = MlFeatureExtractor.Extract(ToBytes(builder)).Features;

        features["dec:source:delimited:log"].Should().BeGreaterThan(0);
        features["dec:shell_token:log"].Should().BeGreaterThan(0);
    }

    [Theory]
    [InlineData("1.0.7.2")]
    [InlineData("127.0.0.1")]
    [InlineData("100,200,300,400")]
    [InlineData("2026-10-29")]
    [InlineData("83_116-97")]
    public void TryDecodeDelimitedDecimals_RejectsVersionsAddressesAndMixedSeparators(string literal)
    {
        DecodedStringCollector.TryDecodeDelimitedDecimals(literal).Should().BeNull();
    }

    [Fact]
    public void Extract_FlagsPeBytesBehindMediaResourceName()
    {
        var inner = TestAssemblyBuilder.Create("InnerImage");
        var outer = TestAssemblyBuilder.Create("OuterImage");
        outer.Module.Resources.Add(new EmbeddedResource("Assets.icon.png", ManifestResourceAttributes.Private, ToBytes(inner)));
        var plain = TestAssemblyBuilder.Create("OuterPlain");
        plain.Module.Resources.Add(new EmbeddedResource("Deps.Library.dll", ManifestResourceAttributes.Private, ToBytes(inner)));

        MlFeatureExtractor.Extract(ToBytes(outer)).Features["rsrc:pe_disguised"].Should().Be(1);
        MlFeatureExtractor.Extract(ToBytes(plain)).Features["rsrc:pe_disguised"].Should().Be(0);
    }

    [Fact]
    public void Extract_ExpandsEmbeddedBatchSubstringObfuscation()
    {
        const string script =
            "@echo off\r\n" +
            "set \"k=ershellxxpowyy\"\r\n" +
            "set \"t=%TEMP%\"\r\n" +
            "%k:~9,3%%k:~0,7% -nop -w hidden -c \"iwr x -OutFile s.bat\"\r\n" +
            "exit /b\r\n";
        var builder = TestAssemblyBuilder.Create("ResourceFixture");
        builder.Module.Resources.Add(new EmbeddedResource("Payload", ManifestResourceAttributes.Private,
            Encoding.ASCII.GetBytes(script)));

        var features = MlFeatureExtractor.Extract(ToBytes(builder)).Features;

        features["rsrc:text"].Should().Be(1);
        features["rsrc:script_like"].Should().Be(1);
        features["rsrc:substring_expansions:log"].Should().BeGreaterThan(0);
        features["rsrc:shell_token:log"].Should().Be(0, "the raw script never spells the command");
        features["rsrc:expanded:shell_token:log"].Should().BeGreaterThan(0);
        features["rsrc:expanded:exe_ext:log"].Should().BeGreaterThan(0);
        features["rsrc:expansion_gain:log"].Should().BeGreaterThan(0);
    }

    [Fact]
    public void Extract_InspectsEmbeddedManagedAssemblyCapabilities()
    {
        var inner = TestAssemblyBuilder.Create("InnerFixture");
        inner.AddType("Inner.Stage")
            .AddMethod("Run", MethodAttributes.Public | MethodAttributes.Static)
            .EmitString("payload")
            .EmitCallWithParams("System.Diagnostics.Process", "Start", inner.Module.TypeSystem.Object,
                inner.Module.TypeSystem.String)
            .EmitPop()
            .EndMethod();
        var outer = TestAssemblyBuilder.Create("OuterFixture");
        outer.Module.Resources.Add(new EmbeddedResource("blob", ManifestResourceAttributes.Private, ToBytes(inner)));

        var features = MlFeatureExtractor.Extract(ToBytes(outer)).Features;

        features["res:embedded_pe"].Should().Be(1);
        features["nested:managed"].Should().Be(1);
        features["nested:cap:process"].Should().Be(1);
        features["cap:process"].Should().Be(0, "the outer assembly itself references no process API");
    }

    [Fact]
    public void Extract_WhenInputIsNotManaged_FlagsMetadataUnavailable()
    {
        var features = MlFeatureExtractor.Extract(new byte[] { 0x4D, 0x5A, 0x00, 0x01, 0x02 }).Features;

        features["managed"].Should().Be(0);
        features["metadata_unavailable"].Should().Be(1);
        features.Keys.Should().NotContain(name => name.StartsWith("cap:"));
    }

    [Fact]
    public void Extract_SummarizesDataFlowChainsOnlyWhenFindingsSupplied()
    {
        var chain = new DataFlowChain("c1", DataFlowPattern.EmbeddedResourceDropAndExecute, Severity.Critical, "s", "m");
        chain.Nodes.Add(new DataFlowNode("m:1", "GetManifestResourceStream", DataFlowNodeType.Source,
            "stream/byte[] (embedded resource)", 1));
        chain.Nodes.Add(new DataFlowNode("m:9", "Process.Start", DataFlowNodeType.Sink, "Executes process", 9));
        var finding = new ScanFinding("m", "flow", Severity.Critical) { DataFlowChain = chain };
        var bytes = BuildConcatenatedProcessLauncher();

        var withFlows = MlFeatureExtractor.Extract(bytes, new[] { finding }).Features;
        var withoutFlows = MlFeatureExtractor.Extract(bytes).Features;

        withFlows["df:flow:resource_to_process:log"].Should().BeGreaterThan(0);
        withFlows["df:pattern:EmbeddedResourceDropAndExecute:log"].Should().BeGreaterThan(0);
        withoutFlows.Keys.Should().NotContain(name => name.StartsWith("df:"));
    }

    [Fact]
    public void Extract_IsDeterministic()
    {
        var bytes = BuildConcatenatedProcessLauncher();

        var first = MlFeatureExtractor.Extract(bytes).Features;
        var second = MlFeatureExtractor.Extract(bytes).Features;

        second.Should().Equal(first);
    }

    [Fact]
    public void UserStringReader_ReturnsHeapLiterals()
    {
        var builder = TestAssemblyBuilder.Create("StringsFixture");
        builder.AddType("Fixture.Strings").AddMethod("Run", MethodAttributes.Public | MethodAttributes.Static)
            .EmitString("alpha").EmitPop().EmitString("beta-literal").EmitPop().EndMethod();

        MetadataUserStringReader.TryReadUserStrings(ToBytes(builder), out var strings).Should().BeTrue();

        strings.Should().Contain(new[] { "alpha", "beta-literal" });
    }

    [Theory]
    [InlineData("set \"v=abcdef\"\n%v:~1,3%", "bcd")]
    [InlineData("set \"v=abcdef\"\n%v:~-2%", "ef")]
    [InlineData("set \"v=abcdef\"\n%v:~2,-1%", "cde")]
    [InlineData("set v=abc\nset w=%v%x\n%w%", "abcx")]
    [InlineData("%missing%tail", "tail")]
    public void BatchEmulator_ExpandsVariablesAsText(string script, string expected)
    {
        BatchScriptEmulator.Emulate(script).Should().Equal(expected);
    }

    /// <summary>
    /// OnInitializeMelon calls Helper, which concatenates "powe" + "rshell.exe" + " -nop" and passes
    /// the result to Process.Start.
    /// </summary>
    private static byte[] BuildConcatenatedProcessLauncher()
    {
        var builder = TestAssemblyBuilder.Create("FixtureLauncher");
        var module = builder.Module;
        var type = builder.AddType("Fixture.Launcher");
        var helper = type.AddMethod("Helper", MethodAttributes.Public | MethodAttributes.Static)
            .EmitString("powe")
            .EmitString("rshell.exe")
            .EmitString(" -nop")
            .EmitCallWithParams("System.String", "Concat", module.TypeSystem.String,
                module.TypeSystem.String, module.TypeSystem.String, module.TypeSystem.String)
            .EmitCallWithParams("System.Diagnostics.Process", "Start", module.TypeSystem.Object, module.TypeSystem.String)
            .EmitPop();
        helper.EndMethod();
        type.AddMethod("OnInitializeMelon")
            .EmitCallInternal(helper.MethodDefinition)
            .EndMethod();
        return ToBytes(builder);
    }

    private static byte[] ToBytes(TestAssemblyBuilder builder)
    {
        using var stream = builder.ToStream();
        return stream.ToArray();
    }
}
