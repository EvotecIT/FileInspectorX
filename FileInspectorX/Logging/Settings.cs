namespace FileInspectorX;

/// <summary>
/// Global settings for the FileInspectorX library.
/// Controls verbosity (via <see cref="InternalLogger"/>) and read budgets used during detection.
/// </summary>
/// <remarks>
/// These settings are global and mutable. Configure once at application startup.
/// Concurrent mutation can lead to inconsistent detection results. If you must change
/// settings at runtime, protect updates with your own lock. Some collections (such as
/// <see cref="DetectionScoreAdjustments"/>) use thread-safe types by default to avoid
/// concurrent collection exceptions, but changes across multiple settings are not atomic.
/// </remarks>
public class Settings {
    /// <summary>
    /// The logger instance.
    /// </summary>
    protected static InternalLogger _logger = new InternalLogger();

    /// <summary>
    /// Gets the internal logger instance.
    /// </summary>
    public static InternalLogger Logger => _logger;

    /// <summary>
    /// Gets or sets a value indicating whether error logging is enabled.
    /// </summary>
    public bool Error {
        get => _logger.IsError;
        set => _logger.IsError = value;
    }

    /// <summary>
    /// Gets or sets a value indicating whether verbose logging is enabled.
    /// </summary>
    public bool Verbose {
        get => _logger.IsVerbose;
        set => _logger.IsVerbose = value;
    }

    /// <summary>
    /// Gets or sets a value indicating whether warning logging is enabled.
    /// </summary>
    public bool Warning {
        get => _logger.IsWarning;
        set => _logger.IsWarning = value;
    }

    /// <summary>
    /// Gets or sets a value indicating whether progress logging is enabled.
    /// </summary>
    public bool Progress {
        get => _logger.IsProgress;
        set => _logger.IsProgress = value;
    }

    /// <summary>
    /// Gets or sets a value indicating whether debug logging is enabled.
    /// </summary>
    public bool Debug {
        get => _logger.IsDebug;
        set => _logger.IsDebug = value;
    }

    /// <summary>
    /// The lock object
    /// </summary>
    protected readonly object _LockObject = new object();

    /// <summary>
    /// Maximum number of bytes that Detect and its helpers may scan when they choose to scan beyond the initial header.
    /// Used in places like ISO fallback scanning. Defaults to 1 MB.
    /// </summary>
    public static int DetectionReadBudgetBytes { get; set; } = 1_000_000;

    /// <summary>
    /// Number of bytes to read as the primary header when Detect(Stream) samples a file. Defaults to 4096.
    /// </summary>
    public static int HeaderReadBytes { get; set; } = 4096;

    /// <summary>
    /// When true, detection emits debug logs with candidate scores and alternatives.
    /// </summary>
    public static bool DetectionLogCandidates { get; set; } = false;

    /// <summary>
    /// Maximum number of alternative detection candidates to keep. Default 5.  
    /// </summary>
    public static int DetectionMaxAlternatives { get; set; } = 5;

    /// <summary>
    /// Minimum score gap required to replace the primary detection with a higher-scoring alternative.
    /// Default 6.
    /// </summary>
    public static int DetectionPrimaryScoreMargin { get; set; } = 6;

    /// <summary>
    /// Score gap within which a declared extension can act as a tie-breaker.
    /// Default 2.
    /// </summary>
    public static int DetectionDeclaredTieBreakerMargin { get; set; } = 2;

    /// <summary>
    /// Score threshold for considering a candidate a strong alternative when comparing declared vs detected types.
    /// Default 80.
    /// </summary>
    public static int DetectionStrongCandidateScoreThreshold { get; set; } = 80;

    internal static readonly IDictionary<string, int> DefaultScoreAdjustments =
        new System.Collections.Concurrent.ConcurrentDictionary<string, int>(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Optional score adjustments for detection candidates keyed by extension or reason.
    /// Keys can be plain (e.g., "ps1") or prefixed (e.g., "ext:ps1", "reason:text:ps1").
    /// Note: Configure at startup; avoid concurrent mutation during detection.
    /// </summary>
    public static IDictionary<string, int> DetectionScoreAdjustments { get; set; } = DefaultScoreAdjustments;

    /// <summary>
    /// Score boost applied when a candidate matches the declared extension.
    /// Default 3.
    /// </summary>
    public static int DetectionDeclaredExtensionBoost { get; set; } = 3;

    /// <summary>
    /// Score boost when JSON structural validation succeeds (candidate scoring).
    /// Default 6.
    /// </summary>
    public static int DetectionJsonValidBoost { get; set; } = 6;

    /// <summary>
    /// Score boost when XML well-formedness validation succeeds (candidate scoring).
    /// Default 6.
    /// </summary>
    public static int DetectionXmlWellFormedBoost { get; set; } = 6;

    /// <summary>
    /// Score boost for NDJSON candidates when two consecutive JSON lines are detected.
    /// Default 8.
    /// </summary>
    public static int DetectionNdjsonLines2Boost { get; set; } = 8;

    /// <summary>
    /// Score boost for NDJSON candidates when three consecutive JSON lines are detected.
    /// Default 10.
    /// </summary>
    public static int DetectionNdjsonLines3Boost { get; set; } = 10;

    /// <summary>
    /// Penalty applied to script candidates when markdown is likely and the declared extension is markdown.
    /// Default -10.
    /// </summary>
    public static int DetectionMarkdownDeclaredPenalty { get; set; } = -10;

    /// <summary>
    /// Penalty applied to script candidates when markdown has structural cues (fence/heading).
    /// Default -8.
    /// </summary>
    public static int DetectionMarkdownStructuralPenalty { get; set; } = -8;

    /// <summary>
    /// Penalty applied to script candidates when markdown is likely (non-structural).
    /// Default -6.
    /// </summary>
    public static int DetectionMarkdownPenalty { get; set; } = -6;

    /// <summary>
    /// Penalty applied to log candidates when script cues are present.
    /// Default -8.
    /// </summary>
    public static int DetectionLogPenaltyFromScript { get; set; } = -8;

    /// <summary>
    /// Penalty applied to script candidates when log cues are present.
    /// Default -8.
    /// </summary>
    public static int DetectionScriptPenaltyFromLog { get; set; } = -8;

    /// <summary>
    /// Penalty applied to log candidates when markdown is likely.
    /// Default -4.
    /// </summary>
    public static int DetectionLogPenaltyFromMarkdown { get; set; } = -4;

    /// <summary>
    /// Penalty applied to JSON candidates when script cues are present.
    /// Default -4.
    /// </summary>
    public static int DetectionJsonPenaltyFromScript { get; set; } = -4;

    /// <summary>
    /// Penalty applied to JSON candidates when log cues are present.
    /// Default -4.
    /// </summary>
    public static int DetectionJsonPenaltyFromLog { get; set; } = -4;

    /// <summary>
    /// Penalty applied to YAML candidates when log cues are present.
    /// Default -6.
    /// </summary>
    public static int DetectionYamlPenaltyFromLog { get; set; } = -6;

    /// <summary>
    /// Penalty applied to YAML candidates when script cues are present.
    /// Default -4.
    /// </summary>
    public static int DetectionYamlPenaltyFromScript { get; set; } = -4;

    /// <summary>
    /// Penalty applied to markdown candidates when INI cues are strong.
    /// Default -6.
    /// </summary>
    public static int DetectionMarkdownPenaltyFromIni { get; set; } = -6;

    /// <summary>
    /// Penalty applied to plain text candidates when script cues are present.
    /// Default -8.
    /// </summary>
    public static int DetectionPlainTextPenaltyFromScript { get; set; } = -8;

    /// <summary>
    /// Penalty applied to plain text candidates when log cues are present.
    /// Default -6.
    /// </summary>
    public static int DetectionPlainTextPenaltyFromLog { get; set; } = -6;

    /// <summary>
    /// Penalty applied to plain text candidates when markdown is likely.
    /// Default -4.
    /// </summary>
    public static int DetectionPlainTextPenaltyFromMarkdown { get; set; } = -4;

    /// <summary>
    /// Maximum bytes to sample when classifying plain text.
    /// Default 2048.
    /// </summary>
    public static int PlainTextSampleBytes { get; set; } = 2048;

    /// <summary>
    /// Minimum ratio of printable bytes required to classify as plain text.
    /// Default 0.85.
    /// </summary>
    public static double PlainTextPrintableMinRatio { get; set; } = 0.85;

    /// <summary>
    /// Maximum ratio of control bytes allowed for plain text classification.
    /// Default 0.02.
    /// </summary>
    public static double PlainTextControlMaxRatio { get; set; } = 0.02;

    /// <summary>
    /// Optional override for the dangerous extension set. When non-null and non-empty,
    /// behavior is controlled by <see cref="DangerousExtensionsOverrideMode"/>.
    /// </summary>
    public static ISet<string>? DangerousExtensionsOverride { get; set; } = null;

    /// <summary>
    /// Controls how <see cref="DangerousExtensionsOverride"/> is applied.
    /// Default Replace (override list replaces the built-in set).
    /// </summary>
    public static DangerousExtensionsOverrideMode DangerousExtensionsOverrideMode { get; set; } = DangerousExtensionsOverrideMode.Replace;

    /// <summary>
    /// Maximum number of ZIP entries to enumerate when guessing ZIP subtypes (apk/jar/ipa/nupkg/od*).
    /// Default 100000. Set to 0 to skip subtype guessing for large or adversarial archives.
    /// </summary>
    public static int ZipSubtypeMaxEntries { get; set; } = 100_000;

    /// <summary>
    /// When true, <see cref="FileInspector.Detect(string)"/> performs a best-effort XML well-formedness check for
    /// Group Policy ADMX/ADML files (declared or detected) using a secure XmlReader (DTD prohibited).
    /// Default true to reduce false positives and surface malformed GPO templates explicitly.
    /// </summary>
    public static bool AdmxAdmlXmlWellFormednessValidationEnabled { get; set; } = true;

    /// <summary>
    /// When true, JSON structural validation is performed for JSON detections/validation paths.
    /// Default true.
    /// </summary>
    public static bool JsonStructuralValidationEnabled { get; set; } = true;

    /// <summary>
    /// Maximum number of bytes to validate when JSON structural validation is enabled.
    /// Default 5 MB. Set to 0 to disable the size cap.
    /// </summary>
    public static int JsonStructuralValidationMaxBytes { get; set; } = 5_000_000;

    /// <summary>
    /// Maximum time in milliseconds for JSON structural validation.
    /// Defaults to 4000 ms. Set to 0 to disable timeouts.
    /// </summary>
    public static int JsonStructuralValidationTimeoutMs { get; set; } = 4000;

    /// <summary>
    /// Maximum nesting depth accepted by JSON structural validation.
    /// Defaults to 128. Values less than 1 reject all container nesting.
    /// </summary>
    public static int JsonStructuralValidationMaxDepth { get; set; } = 128;

    /// <summary>
    /// Maximum encoded byte length accepted for an individual NetCDF name.
    /// Defaults to 64 KiB to bound validation allocations for untrusted metadata.
    /// </summary>
    public static int NetCdfNameMaxBytes { get; set; } = 64 * 1024;

    /// <summary>
    /// Maximum file size in bytes to validate when <see cref="AdmxAdmlXmlWellFormednessValidationEnabled"/> is true.
    /// Defaults to 5 MB.
    /// </summary>
    public static long AdmxAdmlXmlWellFormednessMaxBytes { get; set; } = 5_000_000;

    /// <summary>
    /// Maximum time in milliseconds for XML well-formedness checks (including ADMX/ADML).
    /// Defaults to 4000 ms. Set to 0 to disable timeouts.
    /// </summary>
    public static int XmlWellFormednessTimeoutMs { get; set; } = 4000;

    /// <summary>
    /// Maximum file size in bytes for XML well-formedness checks of XML and declaration-less XML text.
    /// Defaults to 100 MB, which is also the ceiling; values of 0 or less use the ceiling.
    /// Larger XML is still detected, but its structure is reported as not validated.
    /// </summary>
    public static long XmlWellFormednessMaxBytes { get; set; } = 100L * 1024L * 1024L;

    /// <summary>
    /// JS minified heuristic: minimum total characters to consider the heuristic.
    /// </summary>
    public static int JsMinifiedMinLength { get; set; } = 1024;

    /// <summary>
    /// JS minified heuristic: flag when average line length exceeds this many characters.
    /// </summary>
    public static int JsMinifiedAvgLineThreshold { get; set; } = 400;

    /// <summary>
    /// JS minified heuristic: ratio of non-whitespace characters to total length required to flag.
    /// </summary>
    public static double JsMinifiedDensityThreshold { get; set; } = 0.85;

    /// <summary>
    /// When true, Analyze() performs lightweight security scanning for scripts/text to produce neutral SecurityFindings.
    /// </summary>
    public static bool SecurityScanScripts { get; set; } = true;
    /// <summary>
    /// When true, scans text/script content for generic secrets (private keys, JWTs, key=... patterns). Emits neutral codes only.
    /// </summary>
    public static bool SecretsScanEnabled { get; set; } = true;

    /// <summary>
    /// When true, computes top tokens for script/log text and attaches them to <see cref="FileAnalysis.TopTokens"/>.
    /// Default false.
    /// Note: enabling this can surface sensitive keywords from scripts/logs.
    /// </summary>
    public static bool TopTokensEnabled { get; set; } = false;

    /// <summary>
    /// Maximum bytes to scan when computing top tokens. Default 262144 (256 KB).
    /// Set to 0 to fall back to <see cref="DetectionReadBudgetBytes"/>.
    /// </summary>
    public static int TopTokensMaxBytes { get; set; } = 256 * 1024;

    /// <summary>Maximum number of top tokens to return. Default 8.</summary>
    public static int TopTokensMax { get; set; } = 8;

    /// <summary>Minimum token length to consider. Default 4.</summary>
    public static int TopTokensMinLength { get; set; } = 4;

    /// <summary>Minimum occurrence count to include a token. Default 2.</summary>
    public static int TopTokensMinCount { get; set; } = 2;

    /// <summary>
    /// Maximum number of unique tokens tracked when computing top tokens. Default 10000.
    /// New tokens are dropped once the limit is reached. A hard safety cap of 100000 is applied.
    /// </summary>
    public static int TopTokensMaxUniqueTokens { get; set; } = 10_000;

    /// <summary>
    /// Token substrings to redact from top-token output (case-insensitive). Defaults to common sensitive keywords.
    /// Set to an empty array to disable redaction when top tokens are enabled.
    /// </summary>
    public static string[] TopTokensRedactPatterns { get; set; } = new[]
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "apikey",
        "api_key",
        "bearer",
        "authorization",
        "clientsecret",
        "privatekey",
        "sshkey",
        "connectionstring"
    };

    /// <summary>
    /// Maximum line length to scan for script hints (module/function/class). Default 4096.
    /// </summary>
    public static int ScriptHintMaxLineLength { get; set; } = 4096;

    /// <summary>
    /// Maximum number of lines to scan for script hints. Default 400.
    /// Set to 0 to disable script hint extraction.
    /// </summary>
    public static int ScriptHintMaxLines { get; set; } = 400;

    /// <summary>
    /// When true, the References extractor will attempt to check existence for network paths (UNC/file URLs) it discovers.
    /// Defaults to false to avoid latency or network dependencies.
    /// </summary>
    public static bool CheckNetworkPathsInReferences { get; set; } = false;

    /// <summary>
    /// When true on Windows, perform WinVerifyTrust policy verification for Authenticode (catalog-aware).
    /// </summary>
    public static bool VerifyAuthenticodeWithWinTrust { get; set; } = true;

    /// <summary>
    /// When true, attempt revocation checks during WinVerifyTrust (may require network, slower).
    /// </summary>
    public static bool VerifyAuthenticodeRevocation { get; set; } = false;

    /// <summary>
    /// Obsolete compatibility setting. WinTrust results are intentionally not cached.
    /// </summary>
    [Obsolete("WinTrust results are no longer cached because file metadata cannot safely identify file content.")]
    public static int WinTrustCacheTtlMinutes { get; set; } = 0;

    /// <summary>
    /// Obsolete compatibility setting. WinTrust results are intentionally not cached.
    /// </summary>
    [Obsolete("WinTrust results are no longer cached because file metadata cannot safely identify file content.")]
    public static int WinTrustCacheMaxEntries { get; set; } = 0;

    /// <summary>
    /// When true, MSI/AppX/Installer metadata enrichment is available to callers that also opt in.
    /// Default false because native installer parsing is not a safe default for untrusted files.
    /// </summary>
    public static bool IncludeInstaller { get; set; } = false;

    /// <summary>
    /// When true, MSI CustomAction summary is collected (Windows only) during installer enrichment.
    /// Default false for maximum stability.
    /// </summary>
    public static bool EnableMsiCustomActions { get; set; } = false;
    /// <summary>Include up to five bounded MSI action identifiers. Command text is never included.</summary>
    public static bool IncludeMsiActionSamples { get; set; } = false;

    /// <summary>
    /// When true, MSI SummaryInformation metadata is collected (author/comments/package code/timestamps).
    /// Default false because some real-world MSI packages can crash in msi.dll summary-info calls.
    /// </summary>
    public static bool EnableMsiSummaryInfo { get; set; } = false;

    /// <summary>
    /// Enable ultra-light breadcrumb logging to a local file for crash forensics.
    /// Default false. Can be toggled by env var TIERBRIDGE_BREADCRUMBS=1.
    /// </summary>
    public static bool BreadcrumbsEnabled { get; set; } = false;

    /// <summary>
    /// Optional override for breadcrumb log file path. When null, defaults to %ProgramData%/TierBridge/FileInspectorX.Breadcrumbs.log.
    /// </summary>
    public static string? BreadcrumbsPath { get; set; } = null;

    /// <summary>
    /// Maximum breadcrumb log size in bytes before rotation. Default 5 MB.
    /// </summary>
    public static int BreadcrumbsMaxBytes { get; set; } = 5_000_000;

    /// <summary>
    /// When true, script/text heuristics attempt quick DNS resolution for discovered hostnames (UNC/URLs) to enrich findings.
    /// Default false to avoid network dependency.
    /// </summary>
    public static bool ResolveNetworkHostsInHeuristics { get; set; } = false;

    /// <summary>
    /// Maximum hosts to resolve per file when <see cref="ResolveNetworkHostsInHeuristics"/> is enabled. Default 3.
    /// </summary>
    public static int NetworkHostResolveMax { get; set; } = 3;

    /// <summary>
    /// Timeout in milliseconds for DNS/Ping checks in heuristics. Default 300ms.
    /// </summary>
    public static int NetworkHostResolveTimeoutMs { get; set; } = 300;

    /// <summary>
    /// When true, attempt a short ICMP ping in addition to DNS resolution for discovered hosts.
    /// Default false.
    /// </summary>
    public static bool PingHostsInHeuristics { get; set; } = false;

    /// <summary>
    /// Domains considered trusted/allowed for HTML external links (e.g., your own CDN/domains). Suffix match, case-insensitive.
    /// When all HTML external links are allowed, HtmlHasExternalLinks flag is suppressed.
    /// Also used by script/text heuristics to split discovered hosts into internal vs external counts (net:hosts-int/net:hosts-ext).
    /// </summary>
    public static string[] HtmlAllowedDomains { get; set; } = Array.Empty<string>();

    /// <summary>
    /// When true, ReportView exports full lists of URLs/UNCs discovered in HTML and scripts (in addition to samples).
    /// Defaults to false to keep payloads smaller.
    /// </summary>
    public static bool ReferenceFullListsEnabled { get; set; } = false;

    /// <summary>
    /// When true, generic ReportView exports scanner-host ownership and permission details.
    /// Default false; raw FileAnalysis remains available to trusted local callers.
    /// </summary>
    public static bool ReportHostFileMetadataEnabled { get; set; } = false;

    /// <summary>
    /// When true, script finding evidence may include sanitized source snippets.
    /// Default false because sanitizers cannot prove that arbitrary source text contains no secrets.
    /// </summary>
    public static bool FindingEvidenceSnippetsEnabled { get; set; } = false;

    /// <summary>
    /// When true, reference extraction may query local filesystem existence for extracted paths.
    /// Default false so untrusted references cannot trigger UNC or mapped-drive network access.
    /// </summary>
    public static bool ReferencePathExistenceChecksEnabled { get; set; } = false;

    /// <summary>
    /// Maximum characters read from the Zone.Identifier alternate data stream. Default 64 KiB.
    /// </summary>
    public static int MotwMaxCharacters { get; set; } = 64 * 1024;
    /// <summary>
    /// Maximum number of bytes read from reference-bearing text files (html/xml/scripts/ini/url) during reference extraction.
    /// Default 512 KB. Set to 0 to use the default cap.
    /// </summary>
    public static int ReferenceExtractionMaxBytes { get; set; } = 512 * 1024;
    /// <summary>
    /// Maximum characters for any single exported full reference list. Excess is truncated.
    /// </summary>
    public static int ReferenceFullListsMaxChars { get; set; } = 4000;

    /// <summary>
    /// Assessment score threshold for Warn decision. Default 40.
    /// </summary>
    public static int AssessmentWarnThreshold { get; set; } = 40;

    /// <summary>
    /// Assessment score threshold for Block decision. Default 70.
    /// </summary>
    public static int AssessmentBlockThreshold { get; set; } = 70;

    /// <summary>
    /// Optional list of allowed vendor names (publisher/org) used for a positive hint in assessment.
    /// Matches against InstallerInfo.Publisher/PublisherDisplayName/Manufacturer and Authenticode SignerSubjectCN/O.
    /// </summary>
    public static string[] AllowedVendors { get; set; } = Array.Empty<string>();

    /// <summary>
    /// Vendor match mode for AllowedVendors list. Exact matching is the safe default;
    /// Contains must be selected explicitly for compatibility scenarios.
    /// </summary>
    public static VendorMatchMode VendorMatchMode { get; set; } = VendorMatchMode.Exact;

    /// <summary>
    /// When true, zip/tar container analysis performs a deeper scan of inner entries (bounded by budgets) to detect disguised types and suspicious names.
    /// Defaults to false to keep analysis fast.
    /// </summary>
    public static bool DeepContainerScanEnabled { get; set; } = false;

    /// <summary>
    /// Maximum number of entries to scan deeply inside a container when <see cref="DeepContainerScanEnabled"/> is true. Default 64.
    /// </summary>
    public static int DeepContainerMaxEntries { get; set; } = 64;

    /// <summary>
    /// Maximum number of bytes to read from each inner entry during deep scan. Default 262144 (256 KB).
    /// </summary>
    public static int DeepContainerMaxEntryBytes { get; set; } = 262_144;

    /// <summary>
    /// Maximum expanded size of one nested archive followed recursively during deep analysis.
    /// This is separate from the smaller direct-entry sampling cap. Default 8 MB.
    /// </summary>
    public static int DeepContainerMaxNestedArchiveBytes { get; set; } = 8 * 1024 * 1024;

    /// <summary>
    /// Maximum nested archive depth followed during deep container analysis. Default 3.
    /// </summary>
    public static int DeepContainerMaxDepth { get; set; } = 3;

    /// <summary>Maximum number of archive entries materialized or enumerated during one inspection.</summary>
    public static int ArchiveMaxEntries { get; set; } = 4_096;

    /// <summary>Maximum ZIP central-directory size accepted before entries are materialized. Defaults to 8 MB.</summary>
    public static long ArchiveMaxCentralDirectoryBytes { get; set; } = 8L * 1024 * 1024;

    /// <summary>Maximum expanded bytes read from any one archive entry. Defaults to 1 MB.</summary>
    public static long ArchiveMaxEntryReadBytes { get; set; } = 1L * 1024 * 1024;

    /// <summary>Maximum expanded bytes read across all entries in one archive inspection. Defaults to 16 MB.</summary>
    public static long ArchiveMaxTotalReadBytes { get; set; } = 16L * 1024 * 1024;

    /// <summary>Maximum uncompressed-to-compressed ratio for an entry that will be opened. Defaults to 200.</summary>
    public static double ArchiveMaxCompressionRatio { get; set; } = 200d;

    /// <summary>
    /// Name indicators for well-known admin/security tools. Checked against inner entry names (case-insensitive) to emit neutral findings like "tool:pingcastle".
    /// </summary>
    public static string[] KnownToolNameIndicators { get; set; } = new[] { "pingcastle", "bloodhound" };

    /// <summary>
    /// Optional list of known tool SHA-256 hashes (lowercase hex). When deep container scanning computes an inner hash that matches, a finding 'toolhash:&lt;name&gt;' is emitted.
    /// </summary>
    public static IReadOnlyDictionary<string,string> KnownToolHashes { get; set; } = new Dictionary<string,string>();

    // Encoded content detection/decoding limits
    /// <summary>
    /// Minimum contiguous base64 characters to consider base64 classification.
    /// </summary>
    public static int EncodedBase64MinBlock { get; set; } = 128;
    /// <summary>
    /// Maximum number of characters to probe in the head for base64 detection.
    /// </summary>
    public static int EncodedBase64ProbeChars { get; set; } = 8192;
    /// <summary>
    /// Ratio of allowed base64 characters among non‑whitespace required to classify as base64.
    /// </summary>
    public static double EncodedBase64AllowedRatio { get; set; } = 0.92;
    /// <summary>
    /// Minimum hex characters (continuous) to classify as hex dump (80 bytes).
    /// </summary>
    public static int EncodedHexMinChars { get; set; } = 160;
    /// <summary>
    /// Number of bytes to read from file head when probing for encoded payloads during Analyze().
    /// </summary>
    public static int EncodedProbeReadBytes { get; set; } = 16 * 1024;
    /// <summary>
    /// Maximum decoded bytes to analyze from encoded payloads.
    /// </summary>
    public static int EncodedDecodeMaxBytes { get; set; } = 128 * 1024;

    // ETL validation (Windows only)
    /// <summary>
    /// ETL validation strategies.
    /// </summary>
    public enum EtlValidationMode {
        /// <summary>Do not perform ETL validation; rely on magic/extension only.</summary>
        Off,
        /// <summary>Magic/extension only (no external tools).</summary>
        MagicOnly,
        /// <summary>Use tracerpt.exe with timeout; avoids native P/Invoke.</summary>
        TracerptOnly,
        /// <summary>Attempt native ETW first, then tracerpt; UNSAFE until native struct usage is fixed.</summary>
        NativeThenTracerpt
    }
    /// <summary>
    /// ETL validation mode. Default MagicOnly for maximum stability.
    /// </summary>
    public static EtlValidationMode EtlValidation { get; set; } = EtlValidationMode.MagicOnly;
    /// <summary>Timeout in milliseconds for the tracerpt probe. Default 4000.</summary>
    public static int EtlProbeTimeoutMs { get; set; } = 4000;
    /// <summary>
    /// When &gt; 0, ETL analysis is short-circuited for files at or above this size (bytes),
    /// returning a lightweight detection-only result to avoid heavy processing on very large traces.
    /// Default 500 MB to avoid heavy processing on very large traces. Set to 0 to disable the size-based shortcut.
    /// </summary>
    public static long EtlLargeFileQuickScanBytes { get; set; } = 500_000_000;
}

/// <summary>
/// Controls how vendor names in AllowedVendors are matched.
/// </summary>
public enum VendorMatchMode
{
    /// <summary>Case-insensitive substring match. This accepts spoofable superstrings and is not recommended for trust policy.</summary>
    Contains = 0,
    /// <summary>Case-insensitive full equality (default).</summary>
    Exact = 1
}

/// <summary>
/// Controls how DangerousExtensionsOverride is applied.
/// </summary>
public enum DangerousExtensionsOverrideMode
{
    /// <summary>Replace the built-in dangerous extension set (default).</summary>
    Replace = 0,
    /// <summary>Merge override entries into the built-in dangerous extension set.</summary>
    Merge = 1
}
