namespace PersonalAV.Core.Scanning;

/// <summary>The "Heuristics" settings section. A file scoring at least <see cref="Threshold"/> is reported as suspicious.</summary>
public sealed class HeuristicOptions
{
    public bool Enabled { get; set; } = true;

    /// <summary>Score (0-100) at which a file is reported. See <see cref="PeHeuristics"/> for the weights.</summary>
    public int Threshold { get; set; } = PeHeuristics.DefaultThreshold;
}
