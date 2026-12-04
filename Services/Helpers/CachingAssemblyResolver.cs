using Mono.Cecil;

namespace MLVScan.Services.Helpers
{
    /// <summary>
    /// Remembers assembly resolution results for one scan, including failures.
    /// </summary>
    /// <remarks>
    /// Cecil resolves a referenced assembly every time a rule resolves a member from it. When the
    /// reference is unavailable, resolvers such as <see cref="DefaultAssemblyResolver"/> probe the file
    /// system again before failing. Obfuscated inputs can trigger that for hundreds of thousands of call
    /// sites. A remembered failure throws the same exception type so rule control flow is unchanged.
    /// </remarks>
    internal sealed class CachingAssemblyResolver : IAssemblyResolver
    {
        private readonly IAssemblyResolver _inner;
        private readonly Dictionary<string, AssemblyDefinition?> _results = new(StringComparer.Ordinal);

        public CachingAssemblyResolver(IAssemblyResolver inner)
        {
            _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        }

        public AssemblyDefinition Resolve(AssemblyNameReference name) =>
            ResolveCore(name, () => _inner.Resolve(name));

        public AssemblyDefinition Resolve(AssemblyNameReference name, ReaderParameters parameters) =>
            ResolveCore(name, () => _inner.Resolve(name, parameters));

        private AssemblyDefinition ResolveCore(AssemblyNameReference name, Func<AssemblyDefinition> resolve)
        {
            if (name == null)
                return resolve();

            var key = name.FullName;
            if (_results.TryGetValue(key, out var cached))
                return cached ?? throw new AssemblyResolutionException(name);

            try
            {
                var resolved = resolve();
                _results[key] = resolved;
                return resolved;
            }
            catch (AssemblyResolutionException)
            {
                _results[key] = null;
                throw;
            }
        }

        public void Dispose() => _inner.Dispose();
    }
}
