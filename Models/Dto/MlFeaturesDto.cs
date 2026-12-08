namespace MLVScan.Models.Dto;

/// <summary>
/// Optional numeric feature vector for offline machine-learning research and shadow scoring.
/// </summary>
/// <remarks>
/// Emitted only when <see cref="ScanResultOptions.IncludeMlFeatures"/> is enabled. Feature names are
/// fixed capability and structure categories; they never contain assembly, type, member or resource
/// names, hashes, paths, URLs or raw strings. Values are counts, ratios, flags, or <c>log1p</c>
/// transforms of counts (names ending in <c>:log</c>). The vector is advisory input for models and
/// never changes findings, threat families or the disposition.
/// </remarks>
public class MlFeaturesDto
{
    /// <summary>
    /// Gets or sets the feature contract version. Any change to names or semantics bumps this value.
    /// </summary>
    public string Version { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the feature values keyed by stable feature name. Absent features are zero.
    /// </summary>
    public Dictionary<string, double> Features { get; set; } = new();
}
