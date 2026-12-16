namespace FileInspectorX;

/// <summary>Outcome of one native MSI enrichment stage.</summary>
public enum MsiStageStatus
{
    /// <summary>Not requested or explicitly disabled.</summary>
    Disabled,
    /// <summary>Metadata was read.</summary>
    Complete,
    /// <summary>No applicable rows or summary fields were present.</summary>
    Absent,
    /// <summary>The platform, database or prerequisite was unavailable.</summary>
    Unavailable,
    /// <summary>A native query or read failed.</summary>
    Failed
}

/// <summary>Per-package MSI outcomes. Optional absent metadata is distinct from a failed read.</summary>
public sealed class MsiInspectionResult
{
    /// <summary>Property table lookup.</summary>
    public MsiStageStatus Properties { get; set; }
    /// <summary>Summary information lookup.</summary>
    public MsiStageStatus Summary { get; set; }
    /// <summary>Custom action enumeration.</summary>
    public MsiStageStatus CustomActions { get; set; }
}
