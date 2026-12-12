using FluentAssertions;
using MLVScan.Services.Helpers;
using Mono.Cecil;
using Xunit;

namespace MLVScan.Core.Tests.Unit.Services.Helpers;

public class CachingAssemblyResolverTests
{
    [Fact]
    public void Resolve_MissingAssembly_ProbesInnerResolverOnce()
    {
        var inner = new CountingResolver(resolved: null);
        using var resolver = new CachingAssemblyResolver(inner);
        var name = new AssemblyNameReference("Missing.Assembly", new Version(1, 0, 0, 0));

        for (var i = 0; i < 3; i++)
        {
            var act = () => resolver.Resolve(name);
            act.Should().Throw<AssemblyResolutionException>();
        }

        inner.Calls.Should().Be(1);
    }

    [Fact]
    public void Resolve_FoundAssembly_ReturnsCachedDefinition()
    {
        var definition = AssemblyDefinition.CreateAssembly(
            new AssemblyNameDefinition("Found.Assembly", new Version(1, 0, 0, 0)),
            "Found.Assembly",
            ModuleKind.Dll);
        var inner = new CountingResolver(definition);
        using var resolver = new CachingAssemblyResolver(inner);
        var name = new AssemblyNameReference("Found.Assembly", new Version(1, 0, 0, 0));

        resolver.Resolve(name).Should().BeSameAs(definition);
        resolver.Resolve(name, new ReaderParameters()).Should().BeSameAs(definition);

        inner.Calls.Should().Be(1);
    }

    [Fact]
    public void Resolve_DifferentVersions_AreCachedSeparately()
    {
        var inner = new CountingResolver(resolved: null);
        using var resolver = new CachingAssemblyResolver(inner);

        var v1 = () => resolver.Resolve(new AssemblyNameReference("Lib", new Version(1, 0, 0, 0)));
        var v2 = () => resolver.Resolve(new AssemblyNameReference("Lib", new Version(2, 0, 0, 0)));
        v1.Should().Throw<AssemblyResolutionException>();
        v2.Should().Throw<AssemblyResolutionException>();

        inner.Calls.Should().Be(2);
    }

    [Fact]
    public void Resolve_NonResolutionException_IsNotCached()
    {
        var inner = new CountingResolver(resolved: null, failWith: () => new BadImageFormatException());
        using var resolver = new CachingAssemblyResolver(inner);
        var name = new AssemblyNameReference("Broken", new Version(1, 0, 0, 0));

        var act = () => resolver.Resolve(name);
        act.Should().Throw<BadImageFormatException>();
        act.Should().Throw<BadImageFormatException>();

        inner.Calls.Should().Be(2);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ResolveMethod_MissingDependencyPreservesRequiredAndOptionalCalls(bool optionalFirst)
    {
        var inner = new CountingResolver(resolved: null);
        using var resolver = new CachingAssemblyResolver(inner);
        using var module = ModuleDefinition.CreateModule("Caller", new ModuleParameters { AssemblyResolver = resolver });
        var scope = new AssemblyNameReference("Absent", new Version(1, 0));
        var type = new TypeReference("Example", "Library", module, scope);
        var call = new MethodReference("Run", module.TypeSystem.Void, type);
        var required = () => CachingAssemblyResolver.ResolveMethod(call);

        if (optionalFirst)
            CachingAssemblyResolver.ResolveMethod(call, allowMissing: true).Should().BeNull();

        required.Should().Throw<AssemblyResolutionException>().Which.AssemblyReference.Should().BeSameAs(scope);
        CachingAssemblyResolver.ResolveMethod(call, allowMissing: true).Should().BeNull();
        inner.Calls.Should().Be(1);

        var local = new TypeDefinition("Example", "Library", TypeAttributes.Public);
        module.Types.Add(local);
        var target = new MethodDefinition("Run", MethodAttributes.Static, module.TypeSystem.Void);
        local.Methods.Add(target);
        var sameName = new MethodReference("Run", module.TypeSystem.Void, local);
        CachingAssemblyResolver.ResolveMethod(sameName).Should().BeSameAs(target);
    }

    [Fact]
    public void ResolveMethod_FailureWithoutAssemblyReference_StillThrowsForRequiredCalls()
    {
        var inner = new CountingResolver(resolved: null, failWith: () => new AssemblyResolutionException(null));
        using var resolver = new CachingAssemblyResolver(inner);
        using var module = ModuleDefinition.CreateModule("Caller", new ModuleParameters { AssemblyResolver = resolver });
        var type = new TypeReference("Example", "Library", module, new AssemblyNameReference("Absent", new Version(1, 0)));
        var call = new MethodReference("Run", module.TypeSystem.Void, type);

        CachingAssemblyResolver.ResolveMethod(call, allowMissing: true).Should().BeNull();
        var required = () => CachingAssemblyResolver.ResolveMethod(call);
        required.Should().Throw<AssemblyResolutionException>();
        inner.Calls.Should().Be(1);
    }

    private sealed class CountingResolver : IAssemblyResolver
    {
        private readonly AssemblyDefinition? _resolved;
        private readonly Func<Exception>? _failWith;

        public CountingResolver(AssemblyDefinition? resolved, Func<Exception>? failWith = null)
        {
            _resolved = resolved;
            _failWith = failWith;
        }

        public int Calls { get; private set; }

        public AssemblyDefinition Resolve(AssemblyNameReference name) => Resolve(name, new ReaderParameters());

        public AssemblyDefinition Resolve(AssemblyNameReference name, ReaderParameters parameters)
        {
            Calls++;
            if (_failWith != null)
                throw _failWith();
            return _resolved ?? throw new AssemblyResolutionException(name);
        }

        public void Dispose()
        {
        }
    }
}
