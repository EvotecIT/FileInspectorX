namespace FileInspectorX;

/// <summary>
/// Coarse decision for consumers that want a simple gate. Generic: no environment/tier semantics.
/// </summary>
public enum AssessmentDecision
{
    /// <summary>
    /// The file appears acceptable based on current signals and thresholds.
    /// </summary>
    Allow = 0,
    /// <summary>
    /// The file contains noteworthy signals; proceed with caution or additional review.
    /// </summary>
    Warn = 1,
    /// <summary>
    /// The file exhibits high‑risk traits; recommended to block by default.
    /// </summary>
    Block = 2,
    /// <summary>
    /// Decision is deferred to a higher‑level policy or human review.
    /// </summary>
    Defer = 3
}

/// <summary>
/// Assessment profile used for parallel risk decisions over the same scoring factors.
/// </summary>
public enum AssessmentProfile
{
    /// <summary>More aggressive thresholds (earlier Warn/Block).</summary>
    Strict = 0,
    /// <summary>Default thresholds from settings.</summary>
    Balanced = 1,
    /// <summary>More permissive thresholds (later Warn/Block).</summary>
    Lenient = 2
}

/// <summary>
/// Compact risk assessment for a single file. Carry a score (0-100), a decision, and stable finding codes.
/// </summary>
public sealed class AssessmentResult
{
    /// <summary>0 (no risk) to 100 (maximum risk).</summary>
    public int Score { get; set; }
    /// <summary>Allow/Warn/Block/Defer decision, computed from Score and signals.</summary>
    public AssessmentDecision Decision { get; set; } = AssessmentDecision.Allow;
    /// <summary>Short, stable codes describing the drivers behind the decision (e.g., "Archive.PathTraversal").</summary>
    public IReadOnlyList<string> Codes { get; set; } = Array.Empty<string>();
    /// <summary>
    /// Breakdown of score contributions by code. Keys mirror entries in <see cref="Codes"/> and values are the weights added to the total score.
    /// </summary>
    public IReadOnlyDictionary<string,int> Factors { get; set; } = new Dictionary<string,int>();
}

/// <summary>
/// Multi-profile assessment view over one analyzed file.
/// Keeps the same score/factors and only varies the decision thresholds by profile.
/// </summary>
public sealed class MultiAssessmentResult
{
    /// <summary>Strict profile result.</summary>
    public AssessmentResult Strict { get; set; } = new AssessmentResult();
    /// <summary>Balanced profile result.</summary>
    public AssessmentResult Balanced { get; set; } = new AssessmentResult();
    /// <summary>Lenient profile result.</summary>
    public AssessmentResult Lenient { get; set; } = new AssessmentResult();
}

public static partial class FileInspector
{
    /// <summary>
    /// Computes assessment results for strict/balanced/lenient profiles using one shared score/factors baseline.
    /// </summary>
    public static MultiAssessmentResult AssessMulti(FileAnalysis a)
        => AssessMulti(a, null);

    /// <summary>Computes all assessment profiles using the supplied immutable policy settings.</summary>
    public static MultiAssessmentResult AssessMulti(FileAnalysis a, InspectionSettings? settings)
    {
        if (a == null) throw new ArgumentNullException(nameof(a));
        using var operation = InspectionOperation.Begin(new DetectionOptions { Settings = settings ?? InspectionOperation.Current?.Settings ?? a.SettingsSnapshot });
        var balanced = Assess(a);
        return AssessMulti(balanced);
    }

    internal static MultiAssessmentResult AssessMulti(AssessmentResult balanced)
    {
        if (balanced == null) throw new ArgumentNullException(nameof(balanced));

        var incomplete = balanced.Decision == AssessmentDecision.Defer && balanced.Codes.Contains("Analysis.Incomplete");
        var strictDecision = incomplete ? AssessmentDecision.Defer : DecideForProfile(balanced.Score, AssessmentProfile.Strict);
        var lenientDecision = incomplete ? AssessmentDecision.Defer : DecideForProfile(balanced.Score, AssessmentProfile.Lenient);
        return new MultiAssessmentResult
        {
            Strict = CloneWithDecision(balanced, strictDecision),
            Balanced = CloneWithDecision(balanced, balanced.Decision),
            Lenient = CloneWithDecision(balanced, lenientDecision)
        };
    }

    /// <summary>
    /// Computes a coarse risk score (0-100) and decision from <see cref="FileAnalysis"/>.
    /// The mapping is intentionally generic; consumers can layer their own policy thresholds.
    /// </summary>
    public static AssessmentResult Assess(FileAnalysis a)
        => Assess(a, null);

    /// <summary>Computes an assessment using the supplied immutable policy settings.</summary>
    public static AssessmentResult Assess(FileAnalysis a, InspectionSettings? settings)
    {
        if (a == null) throw new ArgumentNullException(nameof(a));
        using var operation = InspectionOperation.Begin(new DetectionOptions { Settings = settings ?? InspectionOperation.Current?.Settings ?? a.SettingsSnapshot });
        int score = 0; var codes = new List<string>(32); var factors = new Dictionary<string,int>(32);
        var securityFindings = a.SecurityFindings ?? Array.Empty<string>();

        void Add(string code, int weight)
        {
            if (string.IsNullOrWhiteSpace(code)) return;
            if (weight < 0) score = Math.Max(0, score + weight);
            else score += weight;
            if (factors.TryGetValue(code, out var existing))
            {
                factors[code] = existing + weight;
            }
            else
            {
                codes.Add(code);
                factors[code] = weight;
            }
        }

        var securityFindingCodes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void AddSecurityFindingCode(string code, int weight)
        {
            if (securityFindingCodes.Add(code)) Add(code, weight);
        }
        bool SummaryContainsExtension(string finding, string prefix, Func<string, bool> predicate)
        {
            if (string.IsNullOrWhiteSpace(finding) || !finding.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            var summary = finding.Substring(prefix.Length);
            foreach (var rawEntry in summary.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
            {
                var entry = rawEntry.Trim();
                var colon = entry.IndexOf(':');
                var ext = colon >= 0 ? entry.Substring(0, colon) : entry;
                if (predicate(ext.Trim().ToLowerInvariant()))
                {
                    return true;
                }
            }

            return false;
        }
        bool IsEmbeddedExecutableExtension(string? ext) => ext is "exe" or "dll" or "sys" or "ocx" or "cpl" or "scr" or "com" or "pif" or "msi" or "msp" or "msix" or "appx";
        bool IsEmbeddedScriptExtension(string? ext) => MapScriptLanguageFromExtension(ext) != null;

        var incomplete = !a.AnalysisComplete ||
            a.MsiInspection?.CustomActions is MsiStageStatus.Failed or MsiStageStatus.Unavailable;
        if (incomplete) Add("Analysis.Incomplete", 0);

        // Containers and archives
        bool hasDisguisedExecutables = (a.Flags & ContentFlags.ContainerHasDisguisedExecutables) != 0;
        bool hasAppPackageIdentity =
            a.Installer?.Kind is InstallerKind.Appx or InstallerKind.Msix &&
            !string.IsNullOrWhiteSpace(a.Installer.IdentityName) &&
            !string.IsNullOrWhiteSpace(a.Installer.Publisher) &&
            IsValidAppPackageVersion(a.Installer.Version);
        bool hasAppPackageSubtype =
            hasAppPackageIdentity ||
            string.Equals(a.ContainerSubtype, "appx", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(a.ContainerSubtype, "msix", StringComparison.OrdinalIgnoreCase);
        bool hasInstallerContainer = (a.Flags & ContentFlags.ContainerContainsInstallers) != 0;
        if ((a.Flags & ContentFlags.ArchiveHasPathTraversal) != 0) Add("Archive.PathTraversal", 40);
        if ((a.Flags & ContentFlags.ArchiveHasSymlinks) != 0) Add("Archive.Symlink", 20);
        if ((a.Flags & ContentFlags.ArchiveHasAbsolutePaths) != 0) Add("Archive.AbsolutePath", 15);
        if ((a.Flags & ContentFlags.ContainerContainsExecutables) != 0 && !hasDisguisedExecutables && !hasAppPackageIdentity) Add("Archive.ContainsExecutables", 25);
        if ((a.Flags & ContentFlags.ContainerContainsScripts) != 0 && !hasAppPackageIdentity) Add("Archive.ContainsScripts", 20);
        if (hasInstallerContainer) Add("Archive.ContainsInstallers", 25);
        if ((a.Flags & ContentFlags.ContainerContainsArchives) != 0) Add("Archive.ContainsArchives", 15);
        if (hasDisguisedExecutables) Add("Archive.DisguisedExecutables", 25);

        // Documents with active content
        if ((a.Flags & ContentFlags.HasOoxmlMacros) != 0) Add("Office.Macros", 30);
        if ((a.Flags & ContentFlags.PdfHasJavaScript) != 0) Add("Pdf.JavaScript", 20);
        if ((a.Flags & ContentFlags.PdfHasOpenAction) != 0) Add("Pdf.OpenAction", 15);
        if ((a.Flags & ContentFlags.PdfHasLaunch) != 0) Add("Pdf.Launch", 20);
        if ((a.Flags & ContentFlags.PdfHasRemoteActions) != 0) Add("Pdf.RemoteAction", 20);
        if ((a.Flags & ContentFlags.PdfHasFormSubmission) != 0) Add("Pdf.FormSubmission", 15);
        if ((a.Flags & ContentFlags.PdfHasRichMedia) != 0) Add("Pdf.RichMedia", 20);
        if ((a.Flags & ContentFlags.OfficeHasActiveX) != 0) Add("Office.ActiveX", 30);
        if ((a.Flags & ContentFlags.OfficeHasEmbeddedObjects) != 0) Add("Office.EmbeddedObjects", 15);
        if ((a.Flags & ContentFlags.PdfHasNamesTree) != 0) Add("Pdf.NamesTree", 10);
        if ((a.Flags & ContentFlags.PdfHasXfa) != 0) Add("Pdf.Xfa", 10);
        if ((a.Flags & ContentFlags.PdfEncrypted) != 0) Add("Pdf.Encrypted", 10);
        if ((a.Flags & ContentFlags.ArchiveHasEncryptedEntries) != 0) Add("Archive.EncryptedEntries", 10);
        if ((a.Flags & ContentFlags.OoxmlEncrypted) != 0) Add("Office.Encrypted", 15);
        if ((a.Flags & ContentFlags.PdfManyIncrementalUpdates) != 0) Add("Pdf.ManyUpdates", 5);
        if ((a.Flags & ContentFlags.OfficeExternalLinks) != 0) Add("Office.ExternalLinks", 5);
        if ((a.Flags & ContentFlags.HtmlHasExternalLinks) != 0) Add("Html.ExternalLinks", 5);
        if ((a.Flags & ContentFlags.OfficeRemoteTemplate) != 0) Add("Office.RemoteTemplate", 25);
        if ((a.Flags & ContentFlags.OfficePossibleDde) != 0) Add("Office.PossibleDde", 15);

        // Encoded content signals
        if (!string.IsNullOrWhiteSpace(a.EncodedKind))
        {
            Add("Encoded.Present", 10);
            var innerExt = a.EncodedInnerDetection?.Extension?.ToLowerInvariant();
            if (!string.IsNullOrWhiteSpace(innerExt))
            {
                if (IsEmbeddedExecutableExtension(innerExt)) Add("Encoded.InnerExecutable", 20);
                else if (IsEmbeddedScriptExtension(innerExt)) Add("Encoded.InnerScript", 15);
            }
        }
        // Embedded data URIs in HTML/scripts
        if (securityFindings.Any(s =>
                s.StartsWith("html:data-uri=", StringComparison.OrdinalIgnoreCase) ||
                s.StartsWith("html:data-b64=", StringComparison.OrdinalIgnoreCase) ||
                s.StartsWith("script:data-uri=", StringComparison.OrdinalIgnoreCase) ||
                s.StartsWith("script:data-b64=", StringComparison.OrdinalIgnoreCase)))
        {
            Add("Encoded.Embedded", 10);
        }
        if (securityFindings.Any(s =>
                SummaryContainsExtension(s, "html:data-exts=", IsEmbeddedExecutableExtension) ||
                SummaryContainsExtension(s, "script:data-exts=", IsEmbeddedExecutableExtension)))
        {
            AddSecurityFindingCode("Encoded.EmbeddedExecutable", 20);
        }
        if (securityFindings.Any(s =>
                SummaryContainsExtension(s, "html:data-exts=", IsEmbeddedScriptExtension) ||
                SummaryContainsExtension(s, "script:data-exts=", IsEmbeddedScriptExtension)))
        {
            AddSecurityFindingCode("Encoded.EmbeddedScript", 15);
        }

        // Executables
        if ((a.Flags & ContentFlags.PeLooksPackedUpx) != 0) Add("PE.PackerSuspect", 20);
        if ((a.Flags & ContentFlags.PeHasAuthenticode) != 0 && (a.Signature?.IsSigned == true)) { /* neutral */ }
        if ((a.Flags & ContentFlags.PeNoAslr) != 0) Add("PE.NoASLR", 15);
        if ((a.Flags & ContentFlags.PeNoNx) != 0) Add("PE.NoNX", 20);
        if ((a.Flags & ContentFlags.PeNoCfg) != 0) Add("PE.NoCFG", 15);
        if ((a.Flags & ContentFlags.PeNoHighEntropyVa) != 0 && (a.PeMachine != null && a.PeMachine.IndexOf("64", StringComparison.OrdinalIgnoreCase) >= 0)) Add("PE.NoHighEntropyVA", 5);
        // .NET strong-name signal (mild weight)
        if ((a.Flags & ContentFlags.PeIsDotNet) != 0)
        {
            if (a.DotNetStrongNameSigned == true) { Add("DotNet.StrongName", -5); }
            else if (a.DotNetStrongNameSigned == false) { Add("DotNet.NoStrongName", 5); }
        }

        // Signature quality (if present on PE or package)
        var sig = a.Authenticode;
        bool winTrustReportsNoSignature = sig?.WinTrustStatusCode == TrustENoSignature;
        bool hasSignaturePresence =
            sig?.Present == true ||
            sig?.IsTrustedWindowsPolicy == true ||
            (sig?.WinTrustStatusCode.HasValue == true && !winTrustReportsNoSignature) ||
            !string.IsNullOrWhiteSpace(sig?.SignerSubject) ||
            !string.IsNullOrWhiteSpace(sig?.SignerThumbprint);

        if (sig != null && hasSignaturePresence)
        {
            bool hasSignatureFailure = false;
            if (sig.IsSelfSigned == true)
            {
                Add("Sig.SelfSigned", 20);
                hasSignatureFailure = true;
            }
            if (sig.ChainValid == false)
            {
                Add("Sig.ChainInvalid", 25);
                hasSignatureFailure = true;
            }
            if (sig.EnvelopeSignatureValid == false)
            {
                Add("Sig.BadEnvelope", 15);
                hasSignatureFailure = true;
            }
            if (sig.IsTrustedWindowsPolicy == false && (sig.Present || !winTrustReportsNoSignature))
            {
                Add("Sig.WinTrustInvalid", 25);
                hasSignatureFailure = true;
            }
            if (!hasSignatureFailure && sig.TimestampPresent == false) Add("Sig.NoTimestamp", 5);
        }
        else
        {
            var ext = a.Detection?.Extension?.ToLowerInvariant();
            if (ext is "exe" or "dll" or "sys" or "ocx" or "cpl" or "scr" or "com" or "pif" or "msi" or "msp" or "msix" or "appx" || hasAppPackageSubtype)
                Add("Sig.Absent", 10);
        }

        bool hasSpecificTokenFamilyFinding = securityFindings.Any(f =>
            f.StartsWith("secret:token:", StringComparison.OrdinalIgnoreCase));

        // Scripts/text cues (neutral codes from SecurityFindings)
        foreach (var f in securityFindings)
        {
            if (ScriptFindingRuleCatalog.TryGetRule(f, out var scriptRule))
            {
                AddSecurityFindingCode(scriptRule.AssessmentCode, scriptRule.AssessmentWeight);
                continue;
            }

            switch (f)
            {
                case var t when t != null && t.StartsWith("tool:"):
                    AddSecurityFindingCode("Tool.Indicator", 10);
                    break;
                case "ps:encoded": AddSecurityFindingCode("Script.Encoded", 25); break;
                case "ps:iex": AddSecurityFindingCode("Script.IEX", 20); break;
                case "ps:web-dl": AddSecurityFindingCode("Script.WebDownload", 15); break;
                case "ps:reflection": AddSecurityFindingCode("Script.Reflection", 10); break;
                case "bat:certutil": AddSecurityFindingCode("Script.CertutilDecode", 15); break;
                case "js:mshta": AddSecurityFindingCode("Script.Mshta", 20); break;
                case "js:activex": AddSecurityFindingCode("Script.ActiveX", 15); break;
                case "js:fromcharcode": AddSecurityFindingCode("Script.FromCharCode", 10); break;
                case "py:exec-b64": AddSecurityFindingCode("Script.PyExecB64", 20); break;
                case "py:exec": AddSecurityFindingCode("Script.PyExec", 10); break;
                case "rb:eval": AddSecurityFindingCode("Script.RbEval", 10); break;
                case "lua:exec": AddSecurityFindingCode("Script.LuaExec", 10); break;
                case "dotnet:powershell-host": AddSecurityFindingCode("DotNet.PowerShellHost", 5); break;
                case "script:bitsadmin-transfer": AddSecurityFindingCode("Script.BitsadminTransfer", 15); break;
                case "script:amsi-bypass": AddSecurityFindingCode("Script.AmsiBypass", 30); break;
                case "script:keylogging-api": AddSecurityFindingCode("Script.KeyloggingApi", 35); break;
                case "script:pinvoke": AddSecurityFindingCode("Script.PInvoke", 10); break;
                case "script:foreground-window": AddSecurityFindingCode("Script.ForegroundWindowRead", 6); break;
                case "script:registry-run-key": AddSecurityFindingCode("Script.Persistence", 25); break;
                case "script:registry-modify": AddSecurityFindingCode("Script.RegistryModify", 8); break;
                case "script:scheduled-task": AddSecurityFindingCode("Script.Persistence", 25); break;
                case "script:startup-folder": AddSecurityFindingCode("Script.Persistence", 20); break;
                case "script:vssadmin-shadows": AddSecurityFindingCode("Script.ShadowCopyDeletion", 35); break;
                case "script:cipher-wipe": AddSecurityFindingCode("Script.CipherWipe", 25); break;
                case "script:format-drive": AddSecurityFindingCode("Script.FormatDrive", 40); break;
                case "script:recursive-force-delete": AddSecurityFindingCode("Script.RecursiveForceDelete", 15); break;
                case "script:bcdedit": AddSecurityFindingCode("Script.BootConfigEdit", 20); break;
                case "script:hidden-window": AddSecurityFindingCode("Script.HiddenWindow", 10); break;
                case "script:indirect-exec": AddSecurityFindingCode("Script.IndirectExecution", 20); break;
                case "script:attrib-hidden": AddSecurityFindingCode("Script.AttribHidden", 8); break;
                case "script:credential-dump-hint": AddSecurityFindingCode("Sig.CredentialDumpHint", 30); break;
                case "script:plaintext-credential": AddSecurityFindingCode("Script.PlaintextCredential", 10); break;
                case "script:clipboard-read": AddSecurityFindingCode("Script.ClipboardRead", 8); break;
                case "script:elevation-request": AddSecurityFindingCode("Script.ElevationRequest", 8); break;
                case "script:execution-policy-bypass": AddSecurityFindingCode("Script.ExecutionPolicyBypass", 10); break;
                case "script:defender-tamper": AddSecurityFindingCode("Script.SecurityToolTamper", 35); break;
                case "archive:inner-script-encoded": AddSecurityFindingCode("Archive.InnerScriptEncoded", 10); break;
                case "archive:inner-script-exec": AddSecurityFindingCode("Archive.InnerScriptExec", 15); break;
                case "archive:inner-script-download": AddSecurityFindingCode("Archive.InnerScriptDownload", 15); break;
                case "archive:inner-external-hosts": AddSecurityFindingCode("Archive.InnerExternalHosts", 5); break;
                case "archive:inner-unc": AddSecurityFindingCode("Archive.InnerUncShares", 5); break;
                case "archive:inner-disguised-script": AddSecurityFindingCode("Archive.InnerDisguisedScript", 10); break;
                case var n when n != null && n.StartsWith("net:unc=", StringComparison.OrdinalIgnoreCase):
                    AddSecurityFindingCode("Script.UncShares", 5);
                    break;
                case var n when n != null && n.StartsWith("net:map=", StringComparison.OrdinalIgnoreCase):
                    AddSecurityFindingCode("Script.NetworkDriveMapping", 5);
                    break;
                case var n when n != null && n.StartsWith("net:hosts-ext=", StringComparison.OrdinalIgnoreCase):
                    AddSecurityFindingCode("Script.ExternalHosts", 10);
                    break;
                case "sig:mkatz":
                case "sig:X1001":
                    AddSecurityFindingCode("Sig.MimikatzEncodedHint", 30);
                    break;
                case "sig:sekurlsa":
                case "sig:X1002":
                case "sig:X1006":
                    AddSecurityFindingCode("Sig.SekurlsaEncodedHint", 30);
                    break;
                case "sig:X1003":
                    AddSecurityFindingCode("Sig.DCSyncEncodedHint", 30);
                    break;
                case "sig:X1004":
                    AddSecurityFindingCode("Sig.InvokeMimikatzHint", 30);
                    break;
                case "sig:X1005":
                    AddSecurityFindingCode("Sig.ProcdumpHint", 20);
                    break;
                case "secret:privkey": AddSecurityFindingCode("Secret.PrivateKey", 40); break;
                case "secret:jwt": AddSecurityFindingCode("Secret.JWT", 25); break;
                case "secret:keypattern": AddSecurityFindingCode("Secret.KeyPattern", 15); break;
                case "secret:token":
                    if (!hasSpecificTokenFamilyFinding) AddSecurityFindingCode("Secret.TokenFamily", 30);
                    break;
                case "secret:token:github": AddSecurityFindingCode("Secret.TokenFamily.GitHub", 32); break;
                case "secret:token:gitlab": AddSecurityFindingCode("Secret.TokenFamily.GitLab", 28); break;
                case "secret:token:aws-akid": AddSecurityFindingCode("Secret.TokenFamily.AwsAccessKeyId", 14); break;
                case "secret:token:slack": AddSecurityFindingCode("Secret.TokenFamily.Slack", 32); break;
                case "secret:token:stripe": AddSecurityFindingCode("Secret.TokenFamily.Stripe", 32); break;
                case "secret:token:gcp-apikey": AddSecurityFindingCode("Secret.TokenFamily.GcpApiKey", 16); break;
                case "secret:token:npm": AddSecurityFindingCode("Secret.TokenFamily.Npm", 28); break;
                case "secret:token:azure-sas": AddSecurityFindingCode("Secret.TokenFamily.AzureSas", 30); break;
            }
        }

        // Secret counts add volume-aware weighting. This also covers callers that set Secrets directly.
        var secrets = a.Secrets;
        if (secrets != null)
        {
            ApplySecretCount("Secret.PrivateKey", secrets.PrivateKeyCount, baseWeight: 40, perExtraWeight: 8, maxExtraWeight: 24);
            ApplySecretCount("Secret.JWT", secrets.JwtLikeCount, baseWeight: 25, perExtraWeight: 4, maxExtraWeight: 16);
            ApplySecretCount("Secret.KeyPattern", secrets.KeyPatternCount, baseWeight: 15, perExtraWeight: 2, maxExtraWeight: 12);

            bool hasFamilyBreakdown = secrets.GitHubTokenCount > 0 || secrets.GitLabTokenCount > 0 ||
                                      secrets.AwsAccessKeyIdCount > 0 || secrets.SlackTokenCount > 0 ||
                                      secrets.StripeLiveKeyCount > 0 || secrets.GcpApiKeyCount > 0 ||
                                      secrets.NpmTokenCount > 0 || secrets.AzureSasTokenCount > 0;

            if (hasFamilyBreakdown)
            {
                ApplySecretCount("Secret.TokenFamily.GitHub", secrets.GitHubTokenCount, baseWeight: 32, perExtraWeight: 4, maxExtraWeight: 16);
                ApplySecretCount("Secret.TokenFamily.GitLab", secrets.GitLabTokenCount, baseWeight: 28, perExtraWeight: 3, maxExtraWeight: 14);
                ApplySecretCount("Secret.TokenFamily.AwsAccessKeyId", secrets.AwsAccessKeyIdCount, baseWeight: 14, perExtraWeight: 2, maxExtraWeight: 10);
                ApplySecretCount("Secret.TokenFamily.Slack", secrets.SlackTokenCount, baseWeight: 32, perExtraWeight: 4, maxExtraWeight: 16);
                ApplySecretCount("Secret.TokenFamily.Stripe", secrets.StripeLiveKeyCount, baseWeight: 32, perExtraWeight: 4, maxExtraWeight: 16);
                ApplySecretCount("Secret.TokenFamily.GcpApiKey", secrets.GcpApiKeyCount, baseWeight: 16, perExtraWeight: 2, maxExtraWeight: 10);
                ApplySecretCount("Secret.TokenFamily.Npm", secrets.NpmTokenCount, baseWeight: 28, perExtraWeight: 3, maxExtraWeight: 14);
                ApplySecretCount("Secret.TokenFamily.AzureSas", secrets.AzureSasTokenCount, baseWeight: 30, perExtraWeight: 4, maxExtraWeight: 16);
            }
            else if (!hasSpecificTokenFamilyFinding)
            {
                ApplySecretCount("Secret.TokenFamily", secrets.TokenFamilyCount, baseWeight: 30, perExtraWeight: 4, maxExtraWeight: 20);
            }
        }

        // Name/path issues
        if ((a.NameIssues & NameIssues.DoubleExtension) != 0)
        {
            Add("Name.DoubleExtension", 15);
            // report.pdf.exe: the visible extension hides content that runs when opened.
            var nameDet = a.Detection;
            if (nameDet != null && (nameDet.IsDangerous || DangerousExtensions.IsDangerous(a.DetectedExtension ?? nameDet.Extension)))
                Add("Name.DisguisedExecutable", 30);
        }
        if ((a.NameIssues & NameIssues.BiDiOverride) != 0) Add("Name.BiDiOverride", 25);
        if ((a.NameIssues & NameIssues.ExtensionMismatch) != 0) Add("Name.ExtensionMismatch", 10);

        // Detection reliability / ambiguity
        var det = a.Detection;
        if (det != null)
        {
            var detConfidence = a.DetectionConfidence ?? det.Confidence ?? string.Empty;
            var detReason = a.DetectionReason ?? det.Reason ?? string.Empty;
            var detValidation = a.DetectionValidationStatus ?? det.ValidationStatus ?? string.Empty;
            var detectedExt = a.DetectedExtension ?? det.Extension;
            var guessedExt = a.GuessedExtension ?? det.GuessedExtension;
            var candidateList = det.Candidates ?? Array.Empty<ContentTypeDetectionCandidate>();
            bool lowConfidence = string.Equals(detConfidence, "Low", StringComparison.OrdinalIgnoreCase);
            bool extensionOnly = detReason.StartsWith("extension:", StringComparison.OrdinalIgnoreCase);
            bool hasMultipleCandidates = candidateList.Count > 1;
            bool hasDangerousAlternative = candidateList.Skip(1).Any(static c => c.IsDangerous);
            bool guessedSubtypeDiffers =
                !string.IsNullOrWhiteSpace(guessedExt) &&
                !string.Equals(guessedExt, detectedExt, StringComparison.OrdinalIgnoreCase);
            bool guessedSubtypeDangerous = guessedSubtypeDiffers && DangerousExtensions.IsDangerous(guessedExt);
            bool detectedDangerous =
                det.IsDangerous ||
                DangerousExtensions.IsDangerous(detectedExt);
            bool mismatch = (a.NameIssues & NameIssues.ExtensionMismatch) != 0;
            bool riskyContext =
                detectedDangerous ||
                guessedSubtypeDangerous ||
                hasDangerousAlternative ||
                mismatch;

            if (extensionOnly && riskyContext)
            {
                Add("Type.ExtensionOnlyRisk", 12);
            }
            else if (lowConfidence && riskyContext)
            {
                Add("Type.LowConfidenceRisk", 10);
            }

            // Ambiguity matters when a harmless-looking result could hide a dangerous type. A file already read as a
            // script or executable is scored on its content and signature instead.
            if (hasMultipleCandidates && !detectedDangerous && (riskyContext || lowConfidence))
            {
                Add("Type.AmbiguousCandidates", 8);
            }

            if (hasDangerousAlternative && !detectedDangerous)
            {
                Add("Type.DangerousAlternative", 12);
            }

            if (guessedSubtypeDangerous)
            {
                Add("Type.GuessedSubtypeRisk", 8);
            }

            // A disguise needs a harmless-looking name: a .bat read as PowerShell or an .exe named .cmd hides nothing.
            // Script text in a log, feed or data file opens in a viewer; its content findings still count.
            var declaredTypeExt = System.IO.Path.GetExtension(a.SourceFileName ?? string.Empty).TrimStart('.');
            bool scriptTextInViewerFile = IsViewerOpenedTextExtension(declaredTypeExt.ToLowerInvariant()) && IsTextScriptExtension(detectedExt);
            if (mismatch && detectedDangerous && !DangerousExtensions.IsDangerous(declaredTypeExt) && !scriptTextInViewerFile)
            {
                Add("Type.DangerousMismatch", 30);
            }

            if (!string.IsNullOrWhiteSpace(detValidation) &&
                !string.Equals(detValidation, "passed", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(detValidation, "match", StringComparison.OrdinalIgnoreCase) &&
                (riskyContext || hasMultipleCandidates))
            {
                var weight = string.Equals(detValidation, "skipped", StringComparison.OrdinalIgnoreCase) ? 4 : 8;
                Add("Type.ValidationUncertain", weight);
            }
        }

        // Package vendor presence / allow-list hints
        string? pkgVendor = a.Installer?.PublisherDisplayName ?? a.Installer?.Publisher ?? a.Installer?.Manufacturer;
        var vendorSignature = a.Authenticode;
        bool trustedVendorIdentity = vendorSignature?.Present == true &&
            vendorSignature.EnvelopeSignatureValid == true &&
            vendorSignature.ChainValid == true &&
            vendorSignature.FileHashMatches != false &&
            (vendorSignature.IsTrustedWindowsPolicy == true || vendorSignature.FileHashMatches == true);
        bool packageVendorAllowed = false;
        if (!string.IsNullOrWhiteSpace(pkgVendor))
        {
            Add("Package.VendorPresent", 0);
            packageVendorAllowed = trustedVendorIdentity && IsAllowedVendor(pkgVendor);
            if (packageVendorAllowed) Add("Package.VendorAllowed", -15);
        }
        else if (a.Installer != null)
        {
            // Installer detected but vendor fields missing
            Add("Package.VendorUnknown", 0);
        }
        // Signature vendor allow
        var sigCn = a.Authenticode?.SignerSubjectCN; var sigOrg = a.Authenticode?.SignerSubjectO;
        bool signatureVendorAllowed = trustedVendorIdentity &&
            ((!string.IsNullOrWhiteSpace(sigCn) && IsAllowedVendor(sigCn)) ||
             (!string.IsNullOrWhiteSpace(sigOrg) && IsAllowedVendor(sigOrg)));

        if (!packageVendorAllowed && signatureVendorAllowed) Add("Sig.VendorAllowed", -10);
        else if (a.Authenticode?.Present == true)
        {
            // Signed object but no recognizable vendor name components
            if (!signatureVendorAllowed && string.IsNullOrWhiteSpace(sigCn) && string.IsNullOrWhiteSpace(sigOrg)) Add("Sig.VendorUnknown", 0);
        }

        // MSI CustomActions (Windows-only data)
        var ca = a.Installer?.MsiCustomActions;
        if (ca != null)
        {
            if (ca.CountExe > 0) Add("Msi.CustomActionExe", 20);
            if (ca.CountScript > 0) Add("Msi.CustomActionScript", 20);
            if (ca.CountDll > 0) Add("Msi.CustomActionDll", 10);
        }
        if (string.Equals(a.Installer?.Scope, "PerUser", StringComparison.OrdinalIgnoreCase)) Add("Msi.PerUser", 5);
        if (!string.IsNullOrWhiteSpace(a.Installer?.UrlInfoAbout) || !string.IsNullOrWhiteSpace(a.Installer?.UrlUpdateInfo) || !string.IsNullOrWhiteSpace(a.Installer?.SupportUrl))
            Add("Msi.UrlsPresent", 2);
        if (securityFindings.Any(s => string.Equals(s, "pe:regsvr", StringComparison.OrdinalIgnoreCase)))
            Add("PE.RegSvrExport", 10);

        // Appx/MSIX capabilities and extensions
        var caps = a.Installer?.Capabilities;
        if (caps != null)
        {
            if (caps.Any(c => !string.IsNullOrWhiteSpace(c) && c.IndexOf("runFullTrust", StringComparison.OrdinalIgnoreCase) >= 0))
                Add("Appx.Capability.RunFullTrust", 20);
            if (caps.Any(c => !string.IsNullOrWhiteSpace(c) && c.IndexOf("broadFileSystemAccess", StringComparison.OrdinalIgnoreCase) >= 0))
                Add("Appx.Capability.BroadFileSystemAccess", 15);
        }
        var exts = a.Installer?.Extensions;
        if (exts != null)
        {
            if (exts.Any(e => !string.IsNullOrWhiteSpace(e) && e.IndexOf("windows.protocol", StringComparison.OrdinalIgnoreCase) >= 0))
                Add("Appx.Extension.Protocol", 5);
            if (exts.Any(e => !string.IsNullOrWhiteSpace(e) && e.IndexOf("filetypeassociation", StringComparison.OrdinalIgnoreCase) >= 0))
                Add("Appx.Extension.FTA", 5);
        }

        // Guardrails and clamp
        if (score < 0) score = 0; if (score > 100) score = 100;
        var decision = incomplete
            ? AssessmentDecision.Defer
            : score >= OperationSettings.AssessmentBlockThreshold
                ? AssessmentDecision.Block
                : (score >= OperationSettings.AssessmentWarnThreshold ? AssessmentDecision.Warn : AssessmentDecision.Allow);

        return new AssessmentResult { Score = score, Decision = decision, Codes = codes, Factors = factors };

        void ApplySecretCount(string baseCode, int count, int baseWeight, int perExtraWeight, int maxExtraWeight)
        {
            if (count <= 0) return;
            if (!factors.ContainsKey(baseCode)) Add(baseCode, baseWeight);
            var extra = Math.Max(0, count - 1);
            if (extra <= 0 || perExtraWeight <= 0 || maxExtraWeight <= 0) return;
            int volume = Math.Min(maxExtraWeight, extra * perExtraWeight);
            if (volume > 0) Add(baseCode + ".Volume", volume);
        }
    }

    private static AssessmentResult CloneWithDecision(AssessmentResult source, AssessmentDecision decision)
    {
        var factorsCopy = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var kvp in source.Factors ?? new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase))
        {
            factorsCopy[kvp.Key] = kvp.Value;
        }

        return new AssessmentResult
        {
            Score = source.Score,
            Decision = decision,
            Codes = (source.Codes ?? Array.Empty<string>()).ToArray(),
            Factors = factorsCopy
        };
    }

    private static AssessmentDecision DecideForProfile(int score, AssessmentProfile profile)
    {
        var (warn, block) = GetThresholds(profile);
        return score >= block ? AssessmentDecision.Block :
               (score >= warn ? AssessmentDecision.Warn : AssessmentDecision.Allow);
    }

    private static (int warn, int block) GetThresholds(AssessmentProfile profile)
    {
        int warn = OperationSettings.AssessmentWarnThreshold;
        int block = OperationSettings.AssessmentBlockThreshold;
        switch (profile)
        {
            case AssessmentProfile.Strict:
                warn -= 10;
                block -= 10;
                break;
            case AssessmentProfile.Lenient:
                warn += 10;
                block += 10;
                break;
        }
        return NormalizeThresholds(warn, block);
    }

    private static (int warn, int block) NormalizeThresholds(int warn, int block)
    {
        warn = ClampInt(warn, 1, 99);
        block = ClampInt(block, 2, 100);
        if (block <= warn) block = Math.Min(100, warn + 1);
        return (warn, block);
    }

    private static bool IsViewerOpenedTextExtension(string ext)
        => ext is "txt" or "log" or "xml" or "csv" or "tsv" or "md" or "json" or "atom" or "rss" or "manifest" or "ini" or "cfg" or "conf" or "yml" or "yaml"
           or "html" or "htm" or "csproj" or "props" or "targets" or "nuspec" or "resx" or "config";

    private static bool IsTextScriptExtension(string? ext)
        => (ext ?? string.Empty).Trim().TrimStart('.').ToLowerInvariant() is "ps1" or "psm1" or "psd1" or "js" or "vbs" or "rb" or "py" or "lua" or "sh" or "bat" or "cmd" or "wsf";

    private static int ClampInt(int value, int min, int max)
    {
        if (value < min) return min;
        if (value > max) return max;
        return value;
    }

    private static bool IsAllowedVendor(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return false;
        try {
            var list = OperationSettings.AllowedVendors ?? Array.Empty<string>();
            foreach (var v in list)
            {
                if (string.IsNullOrWhiteSpace(v)) continue;
                if (OperationSettings.VendorMatchMode == VendorMatchMode.Exact)
                {
                    if (string.Equals(name, v, StringComparison.OrdinalIgnoreCase)) return true;
                }
                else
                {
                    var nn = name!;
                    if (nn.IndexOf(v, StringComparison.OrdinalIgnoreCase) >= 0) return true;
                }
            }
        } catch { }
        return false;
    }
}
