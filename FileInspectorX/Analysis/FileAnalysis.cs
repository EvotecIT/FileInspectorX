namespace FileInspectorX;

/// <summary>
/// High-level analysis describing file type, risk flags, metadata and container hints.
/// Produced by <see cref="FileInspector.Analyze(string, FileInspector.DetectionOptions?)"/>.
/// </summary>
public class FileAnalysis {
    // Retain immutable policy for projections and later assessments without holding an operation/token.
    internal InspectionSettings? SettingsSnapshot { get; init; }
    internal bool HasFileSystemSource { get; init; } = true;
    internal string SourceFileName { get; set; } = string.Empty;
    /// <summary>Source display name for correlating batch results. Host directory paths are omitted.</summary>
#if NET8_0_OR_GREATER
    [System.Text.Json.Serialization.JsonInclude]
#endif
    public string SourceName { get => FileInspector.DisplayFileName(SourceFileName); internal set => SourceFileName = FileInspector.DisplayFileName(value); }
    internal InspectionStageStatus? ContentInstallerStatus { get; set; }
    internal IReadOnlyList<string>? ContentInstallerIssues { get; set; }

    /// <summary>Distinguishes unreadable input from readable but unrecognized content.</summary>
    public InspectionInputStatus InputStatus => AnalysisIssues?.Contains("input:read-failed") == true
        ? InspectionInputStatus.Unreadable : Detection?.InputStatus ?? InspectionInputStatus.Unrecognized;

    /// <summary>Typed completion across the recorded stages and compatibility AnalysisComplete flag.</summary>
    public InspectionOutcome Outcome => InputStatus == InspectionInputStatus.Unreadable ? InspectionOutcome.InputUnavailable :
        !AnalysisComplete || StageOutcomes.Any(stage => stage.Status is InspectionStageStatus.Partial or InspectionStageStatus.Unavailable or InspectionStageStatus.Failed)
            ? InspectionOutcome.Partial : InspectionOutcome.Complete;

    /// <summary>Immutable outcomes for detection, structured validation, hashing, learned classification, supported container inspection and assessment.</summary>
#if NET8_0_OR_GREATER
    [System.Text.Json.Serialization.JsonInclude]
#endif
    public IReadOnlyList<InspectionStageResult> StageOutcomes { get; internal set; } = Array.Empty<InspectionStageResult>();

    /// <summary>Immutable per-operation measurements when CollectMetrics was requested. Null otherwise.</summary>
#if NET8_0_OR_GREATER
    [System.Text.Json.Serialization.JsonInclude]
#endif
    public InspectionMetrics? Metrics { get; internal set; }

    /// <summary>True when all requested analyzers completed within their safety budgets.</summary>
    public bool AnalysisComplete { get; set; } = true;

    /// <summary>Stable reason codes explaining why requested analysis was partial.</summary>
    public IReadOnlyList<string>? AnalysisIssues { get; set; }

    /// <summary>Result of magic/heuristic content type detection.</summary>
    public ContentTypeDetectionResult? Detection { get; set; }
    /// <summary>Detected extension (cached from <see cref="Detection"/>).</summary>
    public string? DetectedExtension { get; set; }
    /// <summary>Detected MIME type (cached from <see cref="Detection"/>).</summary>
    public string? DetectedMimeType { get; set; }
    /// <summary>Detection confidence (cached from <see cref="Detection"/>).</summary>
    public string? DetectionConfidence { get; set; }
    /// <summary>Detection reason (cached from <see cref="Detection"/>).</summary>
    public string? DetectionReason { get; set; }
    /// <summary>Optional detailed detection reason (cached from <see cref="Detection"/>).</summary>
    public string? DetectionReasonDetails { get; set; }
    /// <summary>Detection validation status (cached from <see cref="Detection"/>).</summary>
    public string? DetectionValidationStatus { get; set; }
    /// <summary>Detection score (cached from <see cref="Detection"/>).</summary>
    public int? DetectionScore { get; set; }
    /// <summary>Detection dangerous flag (cached from <see cref="Detection"/>).</summary>
    public bool? DetectionIsDangerous { get; set; }
    /// <summary>Broad content category derived from <see cref="Detection"/>.</summary>
    public ContentKind Kind { get; set; } = ContentKind.Unknown;
    /// <summary>Bitmask of analysis signals collected for this file.</summary>
    public ContentFlags Flags { get; set; } = ContentFlags.None;

    // Optional hints
    /// <summary>Best-guess extension when detection is ambiguous (e.g., container subtype).</summary>
    public string? GuessedExtension { get; set; }
    /// <summary>Subtype hint for containers (e.g., jar/apk/epub inside ZIP).</summary>
    public string? ContainerSubtype { get; set; }
    /// <summary>Script language inferred from shebang or structure (e.g., powershell, bash).</summary>
    public string? ScriptLanguage { get; set; }

    // PE triage hints
    /// <summary>CPU architecture string for PE files (e.g., x86, x64, ARM).</summary>
    public string? PeMachine { get; set; }
    /// <summary>Subsystem string for PE files (e.g., Windows GUI, CUI).</summary>
    public string? PeSubsystem { get; set; }
    /// <summary>PE kind (exe/dll/sys) when available.</summary>
    public string? PeKind { get; set; }

    // Container summary (ZIP/TAR)
    /// <summary>Number of entries sampled inside the container.</summary>
    public int? ContainerEntryCount { get; set; }
    /// <summary>Top N extensions encountered inside the container (ordered by frequency).</summary>
    public IReadOnlyList<string>? ContainerTopExtensions { get; set; }

    /// <summary>Version or metadata key/value pairs, when available (e.g., PE/FVI, package manifests).</summary>
    public IReadOnlyDictionary<string, string>? VersionInfo { get; set; }

    /// <summary>Quick summary of signing data availability and certificate table size (lightweight).</summary>
    public SignatureSummary? Signature { get; set; }

    // Text-specific hints
    /// <summary>Estimated number of lines for text-like files based on sample.</summary>
    public int? EstimatedLineCount { get; set; }
    /// <summary>Text subtype such as json, yaml, markdown, log.</summary>
    public string? TextSubtype { get; set; }

    /// <summary>
    /// Security-relevant findings detected by lightweight script/content heuristics.
    /// Elements are short codes like "ps:iex", "ps:encoded", "py:exec-b64", "sig:mkatz".
    /// No raw malware names or signatures are emitted to avoid AV heuristics.
    /// </summary>
    public IReadOnlyList<string>? SecurityFindings { get; set; }

    /// <summary>
    /// Bounded source evidence for selected security findings, such as a script line and redacted snippet.
    /// Codes match entries in <see cref="SecurityFindings"/> when evidence is available.
    /// </summary>
    public IReadOnlyList<FindingEvidence>? SecurityFindingEvidence { get; set; }

    /// <summary>
    /// For scripts, best-effort list of notable cmdlets/verbs seen (e.g., Start-Process, Invoke-WebRequest).
    /// </summary>
    public IReadOnlyList<string>? ScriptCmdlets { get; set; }

    /// <summary>
    /// Top tokens extracted from script/log content when enabled (bounded).
    /// Values are formatted as "token:count".
    /// </summary>
    public IReadOnlyList<string>? TopTokens { get; set; }

    /// <summary>
    /// Normalized file permission/ownership snapshot (best-effort cross-platform).
    /// </summary>
    public FileSecurity? Security { get; set; }

    /// <summary>
    /// Windows PE Authenticode signature summary (when present). Cross-platform, best-effort parsing.
    /// </summary>
    public AuthenticodeInfo? Authenticode { get; set; }

    /// <summary>
    /// For managed PE files: true if the COM descriptor Flags indicate a strong-name signature.
    /// Null when not applicable or not parsed.
    /// </summary>
    public bool? DotNetStrongNameSigned { get; set; }

    /// <summary>
    /// Structured references extracted from the file's content (e.g., command targets from Task Scheduler XML,
    /// GPO scripts lists, URLs). Kept generic to support diverse configuration formats.
    /// </summary>
    public IReadOnlyList<Reference>? References { get; set; }

    /// <summary>
    /// Windows shell properties (Explorer Details), when requested and supported.
    /// </summary>
    public IReadOnlyList<ShellProperty>? ShellProperties { get; set; }

    /// <summary>
    /// Suspicious traits of the file name/path (generic; library-agnostic; see <see cref="NameIssues"/>).
    /// </summary>
    public NameIssues NameIssues { get; set; } = NameIssues.None;

    /// <summary>
    /// When the file is or contains a recognizable installer/package, basic metadata is exposed here.
    /// </summary>
    public InstallerInfo? Installer { get; set; }
    /// <summary>Results of native MSI enrichment when a package was considered for inspection.</summary>
    public MsiInspectionResult? MsiInspection { get; set; }

    /// <summary>
    /// Optional computed assessment (score/decision/codes) when requested.
    /// </summary>
    public AssessmentResult? Assessment { get; set; }
    /// <summary>
    /// Optional captured multi-profile assessment snapshot when requested.
    /// Preserves strict/balanced/lenient decisions from analysis time.
    /// </summary>
    public MultiAssessmentResult? AssessmentProfiles { get; set; }
    /// <summary>
    /// Counts of generic secret indicators discovered in text/script content, when enabled.
    /// </summary>
    public SecretsSummary? Secrets { get; set; }

    /// <summary>
    /// Number of external link definitions detected in OOXML Excel documents (xl/externalLinks/* or workbook rels). Null when not applicable.
    /// </summary>
    public int? OfficeExternalLinksCount { get; set; }

    /// <summary>
    /// Number of encrypted entries detected inside a ZIP container (central directory flags or AES extra field). Null when not applicable.
    /// </summary>
    public int? EncryptedEntryCount { get; set; }
    /// <summary>
    /// Per-entry indicators collected during deep container scan (bounded).
    /// </summary>
    public IReadOnlyList<string>? InnerFindings { get; set; }

    // Inner archive signer summary (from sampled executables inside ZIP/TAR when deep scan is enabled)
    /// <summary>
    /// Preview of notable inner entries found inside an archive (e.g., top executables). Bounded and sampling-based.
    /// </summary>
    public IReadOnlyList<InnerEntryPreview>? ArchivePreviewEntries { get; set; }

    /// <summary>Total inner executables sampled during deep scan.</summary>
    public int? InnerExecutablesSampled { get; set; }
    /// <summary>Number of sampled inner executables that were Authenticode signed.</summary>
    public int? InnerSignedExecutables { get; set; }
    /// <summary>Number of sampled inner executables with a valid chain or trusted WinVerifyTrust policy.</summary>
    public int? InnerValidSignedExecutables { get; set; }
    /// <summary>Counts by publisher (SignerSubjectCN when available) among signed inner executables.</summary>
    public IReadOnlyDictionary<string,int>? InnerPublisherCounts { get; set; }
    /// <summary>Counts by publisher for valid signed inner executables (chain/policy OK).</summary>
    public IReadOnlyDictionary<string,int>? InnerPublisherValidCounts { get; set; }
    /// <summary>Counts by publisher for self-signed inner executables.</summary>
    public IReadOnlyDictionary<string,int>? InnerPublisherSelfSignedCounts { get; set; }

    /// <summary>
    /// Counts of inner entries by executable extension (e.g., exe, dll, msi) gathered during container scan.
    /// </summary>
    public IReadOnlyDictionary<string,int>? InnerExecutableExtCounts { get; set; }

    /// <summary>
    /// Parsed certificate metadata for standalone certificate files (.cer/.crt/.der/.pem).
    /// </summary>
    public CertificateInfo? Certificate { get; set; }

    /// <summary>
    /// For PKCS#7 certificate/signature payloads (.p7b/.spc/.p7s): number of certificates and their subjects (best-effort).
    /// </summary>
    public int? CertificateBundleCount { get; set; }
    /// <summary>
    /// Subjects present in a PKCS#7 certificate/signature payload, when parsed.
    /// </summary>
    public IReadOnlyList<string>? CertificateBundleSubjects { get; set; }

    /// <summary>
    /// When content appears encoded (e.g., base64, hex), indicates the encoding kind.
    /// Values: "base64", "hex".
    /// </summary>
    public string? EncodedKind { get; set; }

    /// <summary>
    /// If an encoded payload was detected and partially decoded, the inner content type detected from the decoded bytes.
    /// </summary>
    public ContentTypeDetectionResult? EncodedInnerDetection { get; set; }
}

    /// <summary>
    /// Lightweight description of an inner archive entry for preview purposes.
    /// </summary>
public sealed class InnerEntryPreview {
    /// <summary>Entry name or path within the container.</summary>
    public string Name { get; set; } = string.Empty;
    /// <summary>Detected type extension when sampled (e.g., exe, dll), if available.</summary>
    public string? DetectedExtension { get; set; }
}

/// <summary>
/// Parsed certificate metadata for standalone certificate files (.cer/.crt/.der/.pem).
/// </summary>
public sealed class CertificateInfo
{
    /// <summary>Certificate subject (distinguished name).</summary>
    public string? Subject { get; set; }
    /// <summary>Certificate issuer (distinguished name).</summary>
    public string? Issuer { get; set; }
    /// <summary>NotBefore validity bound in UTC.</summary>
    public DateTime? NotBeforeUtc { get; set; }
    /// <summary>NotAfter validity bound in UTC.</summary>
    public DateTime? NotAfterUtc { get; set; }
    /// <summary>SHA-1 thumbprint of the certificate.</summary>
    public string? Thumbprint { get; set; }
    /// <summary>Public key algorithm (friendly name or OID value).</summary>
    public string? KeyAlgorithm { get; set; }
    /// <summary>True when the certificate appears self-signed (Subject equals Issuer).</summary>
    public bool? SelfSigned { get; set; }
    /// <summary>True if a local chain build (revocation NoCheck) succeeds.</summary>
    public bool? ChainTrusted { get; set; }
    /// <summary>Subject of the last element in a successfully built chain (root), when available.</summary>
    public string? RootSubject { get; set; }
    /// <summary>True if a Subject Alternative Name (SAN) extension is present.</summary>
    public bool? SanPresent { get; set; }
}
