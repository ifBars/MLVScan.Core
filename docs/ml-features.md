# ML feature vector (`core-static-v2`)

`MlFeatureExtractor` emits a numeric feature vector for offline model research and shadow
scoring. Request it with `ScanResultOptions.IncludeMlFeatures = true` (DevCLI:
`--format schema --ml-features`). It is absent by default. It never changes findings, threat
families or the disposition.

```json
"mlFeatures": { "version": "core-static-v2", "features": { "cap:process": 1, "cg:reach:process": 1, "...": 0 } }
```

## Contract

- Feature names are fixed capability and structure categories. No assembly, type, member or
  resource names, hashes, paths, URLs or raw strings are ever emitted.
- Absent features mean 0. Keys are in ordinal order. Names ending in `:log` hold `ln(1 + count)`.
  Other features are counts, ratios in `[0, 1]`, or 0/1 flags.
- The input is parsed as metadata only: Mono.Cecil reads it in memory, without symbols or
  assembly resolution. Nothing is loaded or executed. Work limits are deterministic counts, so the
  same bytes always give the same vector.
- Any change to a name or its meaning bumps `MlFeatureExtractor.FeatureVersion`.

## Groups

| Prefix | Meaning |
|---|---|
| `managed`, `metadata_unavailable`, `size:log` | Whether the input parsed as a managed assembly, plus its size. |
| `cap:<family>`, `cap:<family>:log`, `cap:families`, `cap:sensitive_ratio` | Capability families over MemberRef `Namespace.Type::Member` spellings: process, network, dynamic_load, reflection_invoke, reflection_write, registry, file_write, resource_read, encoding, cryptography, native_interop, environment, compression, threading_delay. |
| `struct:*`, `str:*`, `res:*` | Type, member-ref and user-string counts; URL, Base64-like, hex-like, shell-token and high-entropy string counts; maximum string length; manifest resource counts, bytes and embedded PEs. |
| `lit:*` | Literal user strings: URLs, shell tokens, executable extensions, staging locations (temp/appdata/startup), LOLBin process names, sensitive API names. |
| `dec:*` | The same shapes over strings recovered from runtime construction and absent from the literal heap. `dec:source:<s>:log` counts recoveries per source: `resolved` (Core's value resolver: concatenation, format, path joins, Base64/encoding transforms), `chars` (char/int arrays), `bytes` (byte arrays), `base64`, `hex`, `numeric` (separator-encoded ASCII), `xor` (Core's fixed-key XOR decoder). `dec:budget_exhausted` flags a capped scan. |
| `rsrc:*` | Embedded resources: text/script-likeness, batch and PowerShell markers, `%var:~a,b%` substring-expansion count and density, shell tokens and URLs before and after text-only batch `set`/`%var%` expansion (`rsrc:expanded:*`, `rsrc:expansion_gain:log`), binary entropy, high-entropy and compressed (gzip/zip/7z/rar/cab) resources. |
| `nested:*` | Managed assemblies embedded as resources, up to depth 2 and 64 assemblies: capability families, URL and shell-token strings, unmanaged PE count. |
| `cg:*` | Intra-assembly call graph from loader entry points (MelonLoader, BepInEx/Unity, SMAPI `Entry`, Bannerlord, Harmony patch bodies, static constructors, module initializers). For each sink family (process, network, dynamic_load, file_write, native_interop including P/Invoke, registry, reflection_invoke): `cg:sites:*`, `cg:reach_sites:*`, `cg:reach:*`, and `cg:min_depth:*` (1 means the sink is in an entry point; 0 means unreachable). Also counts for methods, edges and entry points, the reachable ratio, and module-initializer and static-constructor sinks. |
| `il:*` | Instruction totals and opcode-category ratios: call, branch, constant, string_literal, arithmetic, bitwise, xor, array, field, local, argument, conversion, exception, switch. |
| `df:*` | Only when findings are supplied: Core data-flow chain counts by pattern, cross-method chains, source→sink category pairs (`df:flow:<network\|file\|registry\|resource\|none>_to_<load\|native_exec\|process\|file_write\|network_send\|registry_write\|none>:log`) and decode transforms. These derive from scanner analysis. Research pipelines that want features independent of Core verdicts should drop them. |
| `err:<group>` | That group failed on malformed input; its features may be missing. |

## Compatibility

`managed`, `metadata_unavailable`, `size:log`, `cap:*`, `struct:*`, `str:*` and `res:*` reproduce
the research pipeline's `static-surface-v1` extractor. On the 597 research-corpus files up to 8 MB,
every one of those values matched exactly. The remaining groups are new in `core-static-v1`.

`core-static-v2` adds two features and changes no existing meaning:

- `dec:source:delimited:log` counts literals of three or more decimal character codes joined by one
  consistent separator (for example `83_116_97_114_116` → `Start`), as used by split-and-cast command
  tables. Two-level tables (records joined by a second separator) are decoded record by record. The
  decoded text also feeds the other `dec:*` shape counts.
- All `dec:*` literal decoders now also read string arguments of assembly, module and type custom
  attributes (for example a table hidden in `AssemblyDescription`), capped at 4,096 strings.
- `rsrc:pe_disguised` is 1 when an embedded resource holds PE bytes (`MZ`) but its name ends in a
  media or text extension. This is a structural mismatch, not a name.

## Limitations

- Virtual and interface dispatch, reflection targets and cross-assembly calls are not edges.
  Reachability is a lower bound.
- String recovery is limited by Core's value-resolution budgets. Values that depend on runtime
  input stay unresolved.
- Batch emulation expands only `set` and `%var%` / `%var:~a,b%`. It does not model `for`, `call`,
  delayed expansion (`!var!`) or PowerShell-level obfuscation.
