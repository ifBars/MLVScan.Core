using System.Text;
using System.Text.RegularExpressions;

namespace MLVScan.Services.MachineLearning
{
    /// <summary>
    /// Text-only emulation of batch <c>set</c>, <c>%var%</c> and <c>%var:~start,length%</c> expansion.
    /// </summary>
    /// <remarks>
    /// Embedded loaders hide commands behind substring expansion so keyword searches see only noise.
    /// This expands variables as plain strings to recover the command text. Nothing is executed; the
    /// output is only measured by fixed string-shape patterns.
    /// </remarks>
    internal static class BatchScriptEmulator
    {
        private const int MaxLines = 20_000;
        private const int MaxLineLength = 16_384;
        private const int MaxPasses = 3;

        private static readonly Regex Expansion = new(
            @"%([A-Za-z_][A-Za-z0-9_]*)(:~-?\d+(?:,-?\d+)?)?%", RegexOptions.CultureInvariant);

        private static readonly Regex SubstringExpansion = new(
            @"%[A-Za-z_][A-Za-z0-9_]*:~-?\d+(?:,-?\d+)?%", RegexOptions.CultureInvariant);

        private static readonly Regex QuotedSet = new(@"^set\s+""([^=]+)=(.*?)""?\s*$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        private static readonly Regex PlainSet = new(@"^set\s+([^=\s""]+)=(.*)$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        internal static int CountSubstringExpansions(string text) => SubstringExpansion.Matches(text).Count;

        /// <summary>Returns the non-assignment command lines after variable expansion.</summary>
        internal static List<string> Emulate(string text)
        {
            var environment = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var commands = new List<string>();
            int lineCount = 0;
            foreach (string raw in text.Split('\n'))
            {
                if (++lineCount > MaxLines)
                {
                    break;
                }

                string line = raw.Length > MaxLineLength ? raw.Substring(0, MaxLineLength) : raw;
                line = Expand(line, environment).Replace("^", string.Empty).Trim();
                if (line.Length == 0)
                {
                    continue;
                }

                var match = QuotedSet.Match(line);
                if (!match.Success)
                {
                    match = PlainSet.Match(line);
                }

                if (match.Success)
                {
                    environment[match.Groups[1].Value.Trim()] = match.Groups[2].Value;
                    continue;
                }

                commands.Add(line);
            }

            return commands;
        }

        private static string Expand(string line, IReadOnlyDictionary<string, string> environment)
        {
            for (int pass = 0; pass < MaxPasses; pass++)
            {
                string expanded = Expansion.Replace(line, match => Substitute(match, environment));
                if (expanded.Length > MaxLineLength)
                {
                    expanded = expanded.Substring(0, MaxLineLength);
                }

                if (expanded == line)
                {
                    break;
                }

                line = expanded;
            }

            return line;
        }

        private static string Substitute(Match match, IReadOnlyDictionary<string, string> environment)
        {
            if (!environment.TryGetValue(match.Groups[1].Value, out string? value))
            {
                return string.Empty;
            }

            if (!match.Groups[2].Success)
            {
                return value;
            }

            var parts = match.Groups[2].Value.Substring(2).Split(',');
            if (!int.TryParse(parts[0], out int start))
            {
                return value;
            }

            string slice = start >= 0
                ? (start < value.Length ? value.Substring(start) : string.Empty)
                : value.Substring(Math.Max(0, value.Length + start));
            if (parts.Length > 1 && int.TryParse(parts[1], out int length))
            {
                slice = length >= 0
                    ? slice.Substring(0, Math.Min(length, slice.Length))
                    : slice.Substring(0, Math.Max(0, slice.Length + length));
            }

            return slice;
        }

        internal static string Join(IEnumerable<string> commands)
        {
            var builder = new StringBuilder();
            foreach (string command in commands)
            {
                builder.Append(command).Append('\n');
            }

            return builder.ToString();
        }
    }
}
