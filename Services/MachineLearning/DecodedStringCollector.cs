using System.Text;
using MLVScan.Models.Rules;
using MLVScan.Models.Rules.Helpers;
using MLVScan.Services.Helpers;
using Mono.Cecil;
using Mono.Cecil.Cil;

namespace MLVScan.Services.MachineLearning
{
    /// <summary>
    /// Recovers strings an assembly builds at runtime instead of storing as literals.
    /// </summary>
    /// <remarks>
    /// Sources: Core's call-argument value resolver (concatenation, formatting, path joins, Base64 and
    /// encoding transforms), char/int/byte array construction, Base64, hex and numeric literals, and the
    /// fixed-key XOR decoder Core already recognizes. Only the recovered text is measured; it is never
    /// executed or emitted. Work is bounded by deterministic counts, not time.
    /// </remarks>
    internal static class DecodedStringCollector
    {
        internal static readonly IReadOnlyList<string> Sources =
            new[] { "resolved", "chars", "bytes", "base64", "numeric", "delimited", "hex", "xor" };

        /// <summary>Single characters accepted between decimal character codes in a delimited literal.</summary>
        private const string DelimitedSeparators = "_,;-| `:.";

        private const int MaxArgumentResolutions = 20_000;
        private const int MaxStringsPerSource = 4_096;
        private const int MaxStringLength = 8_192;
        private const int MaxArrayElements = 4_096;
        private const int MaxXorBytes = 256 * 1024;
        private const int MaxAttributeStrings = 4_096;

        private static readonly HashSet<string> StringBuildingMethods = new(StringComparer.Ordinal)
        {
            "System.String::Concat", "System.String::Format", "System.String::Join", "System.String::Replace",
            "System.String::Insert", "System.String::Substring", "System.String::.ctor", "System.String::Reverse",
            "System.Text.StringBuilder::Append", "System.Text.StringBuilder::ToString",
            "System.Text.Encoding::GetString", "System.Convert::FromBase64String", "System.IO.Path::Combine",
            "System.Environment::ExpandEnvironmentVariables", "System.Linq.Enumerable::Reverse",
        };

        internal sealed class Result
        {
            internal Dictionary<string, HashSet<string>> BySource { get; } =
                Sources.ToDictionary(static source => source, static _ => new HashSet<string>(StringComparer.Ordinal));

            internal bool BudgetExhausted { get; set; }

            internal void Add(string source, string? value, ISet<string> literals)
            {
                if (value == null)
                {
                    return;
                }

                value = value.TrimEnd('\0');
                if (value.Length < 4 || literals.Contains(value))
                {
                    return;
                }

                if (value.Length > MaxStringLength)
                {
                    value = value.Substring(0, MaxStringLength);
                }

                var set = BySource[source];
                if (set.Count < MaxStringsPerSource)
                {
                    set.Add(value);
                }
            }

            internal IEnumerable<string> All() => BySource.Values.SelectMany(static set => set).Distinct(StringComparer.Ordinal);
        }

        internal static Result Collect(ModuleDefinition module, IReadOnlyList<string> userStrings)
        {
            var literals = new HashSet<string>(userStrings, StringComparer.Ordinal);
            var result = new Result();
            var methods = TypeCollectionHelper.GetAllTypes(module)
                .SelectMany(static type => type.Methods)
                .Where(static method => method.HasBody)
                .ToList();

            int resolutions = 0;
            foreach (var method in methods)
            {
                var instructions = method.Body.Instructions;
                CollectArrays(method, instructions, result, literals);
                if (resolutions < MaxArgumentResolutions && BuildsStrings(instructions))
                {
                    resolutions = CollectResolvedArguments(method, instructions, result, literals, resolutions);
                }
                else if (resolutions >= MaxArgumentResolutions)
                {
                    result.BudgetExhausted = true;
                }
            }

            foreach (string literal in userStrings.Concat(AttributeStrings(module)))
            {
                CollectLiteralDecodings(literal, result, literals);
            }

            CollectXor(module, methods, result, literals);
            return result;
        }

        private static bool BuildsStrings(Mono.Collections.Generic.Collection<Instruction> instructions)
        {
            foreach (var instruction in instructions)
            {
                if (instruction.Operand is MethodReference called &&
                    StringBuildingMethods.Contains(called.DeclaringType?.FullName + "::" + called.Name))
                {
                    return true;
                }
            }

            return false;
        }

        private static int CollectResolvedArguments(MethodDefinition method,
            Mono.Collections.Generic.Collection<Instruction> instructions, Result result, ISet<string> literals,
            int resolutions)
        {
            var handlers = method.Body.ExceptionHandlers.ToArray();
            for (int index = 0; index < instructions.Count; index++)
            {
                var instruction = instructions[index];
                if (instruction.OpCode.Code is not (Code.Call or Code.Callvirt or Code.Newobj) ||
                    instruction.Operand is not MethodReference called)
                {
                    continue;
                }

                for (int parameter = 0; parameter < called.Parameters.Count; parameter++)
                {
                    if (called.Parameters[parameter].ParameterType.FullName != "System.String")
                    {
                        continue;
                    }

                    if (resolutions++ >= MaxArgumentResolutions)
                    {
                        result.BudgetExhausted = true;
                        return resolutions;
                    }

                    try
                    {
                        if (InstructionValueResolver.TryResolveCallArgumentDisplay(method, called, instructions, index,
                                parameter, handlers, out string display, ValueResolutionLimits.Standard) &&
                            IsRecoveredText(display))
                        {
                            result.Add("resolved", display, literals);
                        }
                    }
                    catch (Exception)
                    {
                        // Resolver failures on malformed IL leave this argument unrecovered.
                    }
                }
            }

            return resolutions;
        }

        /// <summary>Rejects resolver placeholders that carry no recovered characters.</summary>
        private static bool IsRecoveredText(string display)
        {
            if (display.StartsWith("<unknown", StringComparison.Ordinal) ||
                display.StartsWith("<ambiguous", StringComparison.Ordinal))
            {
                return false;
            }

            string stripped = System.Text.RegularExpressions.Regex.Replace(display, "<[^<>]*>", string.Empty);
            return stripped.Trim().Length >= 3;
        }

        private static void CollectArrays(MethodDefinition method,
            Mono.Collections.Generic.Collection<Instruction> instructions, Result result, ISet<string> literals)
        {
            for (int index = 0; index < instructions.Count; index++)
            {
                if (instructions[index].OpCode.Code != Code.Newarr || instructions[index].Operand is not TypeReference element)
                {
                    continue;
                }

                string elementType = element.FullName;
                if (elementType is not ("System.Char" or "System.Byte" or "System.Int32" or "System.UInt16"))
                {
                    continue;
                }

                byte[]? initial = TryGetInitializeArrayData(instructions, index);
                List<long>? values = initial == null ? TryGetElementStores(instructions, index) : null;
                switch (elementType)
                {
                    case "System.Char":
                    case "System.UInt16":
                        if (initial != null)
                        {
                            result.Add("chars", DecodeUtf16(initial), literals);
                        }
                        else if (values != null)
                        {
                            result.Add("chars", CharsFromValues(values), literals);
                        }

                        break;
                    case "System.Int32":
                        var ints = values ?? (initial == null ? null : Enumerable.Range(0, initial.Length / 4)
                            .Select(i => (long)BitConverter.ToInt32(initial, i * 4)).ToList());
                        if (ints != null && ints.Count >= 4 && ints.All(static value => value is >= 9 and <= 126))
                        {
                            result.Add("chars", CharsFromValues(ints), literals);
                        }

                        break;
                    default:
                        var bytes = initial ?? values?.Select(static value => (byte)value).ToArray();
                        if (bytes != null &&
                            ObfuscatedReflectiveExecutionRule.TryDecodePrintableBytes(bytes, out string decoded))
                        {
                            result.Add("bytes", decoded, literals);
                        }

                        break;
                }
            }
        }

        private static byte[]? TryGetInitializeArrayData(Mono.Collections.Generic.Collection<Instruction> instructions,
            int newarrIndex)
        {
            for (int index = newarrIndex + 1; index < Math.Min(instructions.Count, newarrIndex + 4); index++)
            {
                if (instructions[index].OpCode.Code == Code.Ldtoken &&
                    instructions[index].Operand is FieldDefinition { HasFieldRVA: true } field &&
                    index + 1 < instructions.Count &&
                    instructions[index + 1].Operand is MethodReference { Name: "InitializeArray" })
                {
                    return field.InitialValue is { Length: > 0 and <= MaxArrayElements * 4 } data ? data : null;
                }
            }

            return null;
        }

        /// <summary>Reads <c>dup; ldc index; ldc value; stelem</c> runs that fill a new array with constants.</summary>
        private static List<long>? TryGetElementStores(Mono.Collections.Generic.Collection<Instruction> instructions,
            int newarrIndex)
        {
            var values = new SortedDictionary<int, long>();
            int index = newarrIndex + 1;
            while (index + 3 < instructions.Count && values.Count < MaxArrayElements &&
                   instructions[index].OpCode.Code == Code.Dup &&
                   instructions[index + 1].TryResolveInt32Literal(out int position) &&
                   instructions[index + 2].TryResolveInt32Literal(out int value) &&
                   instructions[index + 3].OpCode.Code is Code.Stelem_I1 or Code.Stelem_I2 or Code.Stelem_I4 or Code.Stelem_Any)
            {
                values[position] = value;
                index += 4;
            }

            return values.Count >= 4 ? values.Values.ToList() : null;
        }

        private static string DecodeUtf16(byte[] data)
        {
            var characters = new char[data.Length / 2];
            for (int index = 0; index < characters.Length; index++)
            {
                characters[index] = (char)(data[index * 2] | (data[index * 2 + 1] << 8));
            }

            return new string(characters);
        }

        private static string? CharsFromValues(IEnumerable<long> values)
        {
            var builder = new StringBuilder();
            foreach (long value in values)
            {
                if (value is < 0 or > 0xFFFF)
                {
                    return null;
                }

                builder.Append((char)value);
            }

            string text = builder.ToString();
            int printable = text.Count(static c => c is >= ' ' and <= '~' or '\t' or '\r' or '\n');
            return text.Length > 0 && printable >= text.Length * 0.85 ? text : null;
        }

        private static void CollectLiteralDecodings(string literal, Result result, ISet<string> literals)
        {
            if (literal.Length < 8 || literal.Length > 1_000_000)
            {
                return;
            }

            if (literal.Length >= 16 && literal.Length % 4 == 0 && IsBase64Alphabet(literal))
            {
                try
                {
                    byte[] bytes = Convert.FromBase64String(literal);
                    if (ObfuscatedReflectiveExecutionRule.TryDecodePrintableBytes(bytes, out string decoded))
                    {
                        result.Add("base64", decoded, literals);
                    }
                    else if (bytes.Length >= 8 && bytes.Length % 2 == 0)
                    {
                        string utf16 = DecodeUtf16(bytes);
                        if (utf16.All(static c => c is >= ' ' and <= '~' or '\t' or '\r' or '\n'))
                        {
                            result.Add("base64", utf16, literals);
                        }
                    }
                }
                catch (FormatException)
                {
                }
            }

            if (ObfuscatedReflectiveExecutionRule.TryDecodeHexString(literal, out string hex))
            {
                result.Add("hex", hex, literals);
            }

            result.Add("numeric", EncodedStringLiteralRule.TryDecodeMultiLevelString(literal), literals);
            result.Add("delimited", TryDecodeDelimitedDecimals(literal) ?? TryDecodeDelimitedTable(literal), literals);
        }

        /// <summary>
        /// Decodes a two-level table such as <c>83-116-97`99-109-100</c>: records joined by one separator, each
        /// record a delimited decimal string using a different separator. Records are joined with newlines.
        /// </summary>
        internal static string? TryDecodeDelimitedTable(string literal)
        {
            foreach (char outer in DelimitedSeparators)
            {
                if (literal.IndexOf(outer) < 0)
                {
                    continue;
                }

                string[] records = literal.Split(outer);
                if (records.Length < 2)
                {
                    continue;
                }

                var decoded = new List<string>(records.Length);
                foreach (string record in records)
                {
                    string? text = TryDecodeDelimitedDecimals(record);
                    if (text == null)
                    {
                        decoded = null;
                        break;
                    }

                    decoded.Add(text);
                }

                if (decoded != null)
                {
                    return string.Join("\n", decoded);
                }
            }

            return null;
        }

        /// <summary>
        /// String arguments of assembly, module and type custom attributes. They live in attribute blobs, not
        /// the user-string heap, and can carry encoded tables (for example an <c>AssemblyDescription</c>).
        /// </summary>
        private static IEnumerable<string> AttributeStrings(ModuleDefinition module)
        {
            var providers = new List<ICustomAttributeProvider> { module };
            if (module.Assembly != null)
            {
                providers.Add(module.Assembly);
            }

            providers.AddRange(TypeCollectionHelper.GetAllTypes(module));
            int yielded = 0;
            foreach (var provider in providers)
            {
                if (!provider.HasCustomAttributes)
                {
                    continue;
                }

                foreach (var attribute in provider.CustomAttributes)
                {
                    IList<CustomAttributeArgument> arguments;
                    try
                    {
                        arguments = attribute.ConstructorArguments;
                    }
                    catch (Exception)
                    {
                        continue; // Unresolvable attribute blobs on malformed input.
                    }

                    foreach (var argument in arguments)
                    {
                        if (argument.Value is string text && yielded++ < MaxAttributeStrings)
                        {
                            yield return text;
                        }
                    }
                }
            }
        }

        /// <summary>
        /// Decodes literals such as <c>83_116_97_114_116</c> ("Start"): three or more decimal character codes
        /// joined by one consistent single-character separator, as used by split-and-cast command tables.
        /// </summary>
        /// <remarks>
        /// Version strings, IP addresses and numeric lists decode to control or non-ASCII characters and are
        /// rejected by the printable-text check.
        /// </remarks>
        internal static string? TryDecodeDelimitedDecimals(string literal)
        {
            char separator = '\0';
            var values = new List<long>();
            long current = -1;
            int digits = 0;
            foreach (char c in literal)
            {
                if (c is >= '0' and <= '9')
                {
                    if (++digits > 5)
                    {
                        return null;
                    }

                    current = (current < 0 ? 0 : current * 10) + (c - '0');
                    continue;
                }

                if (current < 0 || DelimitedSeparators.IndexOf(c) < 0 || (separator != '\0' && c != separator))
                {
                    return null;
                }

                separator = c;
                values.Add(current);
                current = -1;
                digits = 0;
            }

            if (current < 0)
            {
                return null;
            }

            values.Add(current);
            return values.Count >= 3 ? CharsFromValues(values) : null;
        }

        private static bool IsBase64Alphabet(string literal)
        {
            foreach (char c in literal)
            {
                if (!(c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '+' or '/' or '='))
                {
                    return false;
                }
            }

            return true;
        }

        private static void CollectXor(ModuleDefinition module, IEnumerable<MethodDefinition> methods, Result result,
            ISet<string> literals)
        {
            var keys = methods.SelectMany(EncodedStringPipelineRule.CollectFixedXorKeys).Distinct().ToList();
            if (keys.Count == 0)
            {
                return;
            }

            int inspected = 0;
            foreach (var field in TypeCollectionHelper.GetAllTypes(module).SelectMany(static type => type.Fields))
            {
                if (!field.HasFieldRVA || field.InitialValue is not { Length: >= 4 and <= 4096 } bytes)
                {
                    continue;
                }

                if (inspected > MaxXorBytes - bytes.Length)
                {
                    result.BudgetExhausted = true;
                    break;
                }

                inspected += bytes.Length;
                foreach (int key in keys)
                {
                    if (EncodedStringPipelineRule.TryDecodeFixedXor(bytes, key, out string decoded))
                    {
                        result.Add("xor", decoded, literals);
                    }
                }
            }
        }
    }
}
