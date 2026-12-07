using System.IO.Compression;
using System.Text;
using System.Security.Cryptography.X509Certificates;

namespace FileInspectorX;

public static partial class FileInspector
{
    private static void TryValidateAdmxAdmlXmlWellFormedness(Stream stream, string path, ContentTypeDetectionResult? det, string? declaredExt)
    {
        if (det is null) return;
        if (!OperationSettings.AdmxAdmlXmlWellFormednessValidationEnabled) return;

        var detExt = (det.Extension ?? string.Empty).Trim().TrimStart('.').ToLowerInvariant();
        var decl = (declaredExt ?? string.Empty).Trim().TrimStart('.').ToLowerInvariant();
        // A declared name is attacker controlled. Only parse when content detection
        // already established an XML-family document.
        bool wantsAdmxAdml = detExt == "admx" || detExt == "adml" ||
                             ((decl == "admx" || decl == "adml") && detExt == "xml");
        if (!wantsAdmxAdml) return;
        using var timing = InspectionOperation.Current?.Measure(InspectionStage.StructuredValidation);

        try
        {
            var max = OperationSettings.AdmxAdmlXmlWellFormednessMaxBytes;
            if (max > 0)
            {
                long len = -1;
                try { if (stream.CanSeek) len = stream.Length; } catch { len = -1; }
                if (len < 0)
                {
                    try { len = new FileInfo(path).Length; } catch { len = -1; }
                }
                if (len > 0 && len > max)
                {
                    det.ValidationStatus = "skipped";
                    det.ValidationIssues = new[] { "xml:validation-size-limit" };
                    return;
                }
            }

            long pos = 0;
            try { if (stream.CanSeek) pos = stream.Position; } catch { pos = 0; }
            try
            {
                if (stream.CanSeek) stream.Seek(0, SeekOrigin.Begin);
                var settings = new System.Xml.XmlReaderSettings
                {
                    DtdProcessing = System.Xml.DtdProcessing.Prohibit,
                    XmlResolver = null,
                    MaxCharactersInDocument = Math.Min(OperationSettings.AdmxAdmlXmlWellFormednessMaxBytes > 0
                        ? OperationSettings.AdmxAdmlXmlWellFormednessMaxBytes
                        : 100L * 1024L * 1024L, 100L * 1024L * 1024L),
                    MaxCharactersFromEntities = 1024,
                    CloseInput = false
                };
                int timeoutMs = Math.Max(0, OperationSettings.XmlWellFormednessTimeoutMs);
                long timeoutTicks = TimeoutHelpers.GetTimeoutTicks(timeoutMs);
                var sw = timeoutTicks > 0 ? System.Diagnostics.Stopwatch.StartNew() : null;
                using var reader = System.Xml.XmlReader.Create(stream, settings);
                while (reader.Read())
                {
                    if (TimeoutHelpers.IsExpired(sw, timeoutTicks))
                        throw new TimeoutException("XML well-formedness validation timed out.");
                    if (reader.Depth > 256)
                    {
                        det.Confidence = "Low";
                        det.Reason = AppendReason(det.Reason, "xml:validation-depth-limit");
                        det.ValidationStatus = "skipped";
                        det.ValidationIssues = new[] { "xml:validation-depth-limit" };
                        return;
                    }
                }
                det.ValidationStatus = "passed";
                det.ValidationIssues = Array.Empty<string>();
            }
            finally
            {
                try { if (stream.CanSeek) stream.Seek(pos, SeekOrigin.Begin); } catch { /* ignore */ }
            }
        }
            catch (System.Xml.XmlException ex)
            {
                Breadcrumbs.Write("XML_MALFORMED", message: ex.Message, path: path);
                if (detExt == "admx" || detExt == "adml" || detExt == "xml") det.Confidence = "Low";
                det.Reason = AppendReason(det.Reason, "xml:malformed");
                det.ValidationStatus = "failed";
                det.ValidationIssues = new[] { "xml:malformed" };
            }
        catch (TimeoutException ex)
        {
            Breadcrumbs.Write("XML_TIMEOUT", message: ex.Message, path: path);
            if (detExt == "admx" || detExt == "adml" || detExt == "xml") det.Confidence = "Low";
            det.Reason = AppendReason(det.Reason, "xml:validation-timeout");
            det.ValidationStatus = "timeout";
            det.ValidationIssues = new[] { "xml:validation-timeout" };
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
        {
            // Ignore validation failures (I/O, access, etc.). Detection must remain best-effort.
            MarkValidationUnavailable(det);
        }
    }

    private static void TryValidateStructuredTextWithBudget(Stream? stream, ContentTypeDetectionResult? det, bool skipAdmxAdml, string? declaredExtension = null)
    {
        if (det == null) return;
        bool rdfXml = string.Equals(det.MimeType, Signatures.RdfXmlMime, StringComparison.Ordinal);
        if (stream?.CanSeek != true)
        {
            if (rdfXml && det.StructuredValidation == StructuredValidationOutcome.NotAttempted)
                MarkStructuredValidationSkipped(det, "xml:validation-incomplete");
            return;
        }

        var ext = (det.Extension ?? string.Empty).Trim().TrimStart('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(ext)) return;
        // A name can disambiguate generic text or weak encoding guesses only after complete structural validation.
        // Format-specific matches stay in charge of their own content.
        string? declared = declaredExtension?.Trim().TrimStart('.').ToLowerInvariant();
        bool canRefine = !det.IsDangerous && ext is ("txt" or "qp" or "hex" or "b64");
        // A bare head with evidence found only through HTML raw-text rules can
        // also be XML. Preserve explicit HTML intent and require full XML proof.
        bool tryAmbiguousHtmlAsXml = ext == "html" && det.ReasonDetails == Signatures.HtmlAmbiguousRawTextEvidence &&
            declared is not ("html" or "htm" or "xhtml");
        bool tryXmlWithoutDeclaration = tryAmbiguousHtmlAsXml || (canRefine && declared == "xml");
        (string Name, string NamespaceUri)? policyRoot = declared switch
        {
            "cmtx" => ("policyComments", "http://www.microsoft.com/GroupPolicy/CommentDefinitions"),
            "cmtl" => ("commentDefinitionResources", "http://www.microsoft.com/GroupPolicy/CommentDefinitions"),
            "tmplx" => ("policyTemplate", "http://www.microsoft.com/GroupPolicy/TemplateDefinitions"),
            "tmpll" => ("templateDefinitionResources", "http://www.microsoft.com/GroupPolicy/TemplateDefinitions"),
            _ => null
        };
        bool tryConnectSchema = declared == "dsml";
        bool tryXmlSubtype = (policyRoot != null || tryConnectSchema) && (canRefine || ext == "xml");
        bool tryDeclaredJson = canRefine && declared == "json";
        bool tryDeclaredLines = (canRefine || ext == "json") && declared is ("jsonl" or "ndjson");
        bool jsonLines = ext == "ndjson" || tryDeclaredLines;
        bool knownJson = ext is "json" or "ndjson";
        bool validateJson = knownJson || tryDeclaredJson || jsonLines;
        string? knownFormat = knownJson ? "json" : (tryXmlSubtype || rdfXml) && ext == "xml" ? "xml" : null;
        if (!tryDeclaredLines && !tryXmlSubtype && ext is ("xml" or "json" or "ndjson") &&
            det.StructuredValidation == StructuredValidationOutcome.Passed)
            return;
        if (ext == "admx" || ext == "adml")
        {
            if (skipAdmxAdml) return;
        }
        else if (ext != "json" && ext != "xml" && !tryXmlWithoutDeclaration && !tryXmlSubtype && !tryDeclaredJson && !jsonLines)
        {
            return;
        }

        const long MaxStructuredValidationBytes = 100L * 1024L * 1024L;
        using var timing = InspectionOperation.Current?.Measure(InspectionStage.StructuredValidation);
        long budget = OperationSettings.DetectionReadBudgetBytes;
        if (budget <= 0)
        {
            if (knownFormat != null) MarkStructuredValidationSkipped(det, knownFormat + ":validation-size-limit");
            return;
        }
        if (budget > MaxStructuredValidationBytes) budget = MaxStructuredValidationBytes;

        long len = -1;
        try { len = stream.Length; } catch { len = -1; }
        if ((tryXmlWithoutDeclaration || tryXmlSubtype || tryDeclaredJson || tryDeclaredLines) && (len <= 0 || len > budget))
        {
            if (knownFormat != null) MarkStructuredValidationSkipped(det, knownFormat + ":validation-size-limit");
            return;
        }
        long readBytes = budget;
        bool budgetLimited = len > 0 && len > budget;
        if (len > 0) readBytes = Math.Min(len, budget);
        if (readBytes <= 0) return;

        long pos = 0;
        try { pos = stream.Position; } catch { pos = 0; }
        byte[] buffer = new byte[(int)Math.Min(readBytes, int.MaxValue)];
        int n = 0;
        try
        {
            stream.Seek(0, SeekOrigin.Begin);
            n = ReadAvailable(stream, buffer, 0, buffer.Length);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
        {
            MarkValidationUnavailable(det);
            return;
        }
        finally
        {
            try { stream.Seek(pos, SeekOrigin.Begin); } catch { /* ignore */ }
        }

        bool complete = len > 0 && n >= len;
        if ((validateJson || tryXmlSubtype || rdfXml) && !complete)
        {
            if (knownFormat != null)
                MarkStructuredValidationSkipped(det, knownFormat + (budgetLimited ? ":validation-size-limit" : ":validation-incomplete"));
            return;
        }
        if (n <= 0) return;

        if (rdfXml)
        {
            using var xmlBytes = new MemoryStream(buffer, 0, n, writable: false);
            var validation = ValidateXmlWellFormed(settings => System.Xml.XmlReader.Create(xmlBytes, settings), n,
                out var issue, requiredRoot: ("RDF", Signatures.RdfXmlNamespace));
            RecordXmlValidation(det, validation, issue, budgetLimited: false);
            return;
        }

        if (tryXmlWithoutDeclaration || tryXmlSubtype)
        {
            if (!complete) return;
            using var xmlBytes = new MemoryStream(buffer, 0, n, writable: false);
            if (ValidateXmlWellFormed(settings => System.Xml.XmlReader.Create(xmlBytes, settings), n, out _, genericXmlOnly: true, requiredRoot: policyRoot, requireConnectSchema: tryConnectSchema) == StructuredValidationOutcome.Passed)
            {
                if (tryAmbiguousHtmlAsXml)
                {
                    // This HTML evidence came only from treating XML character
                    // data as tags. Keep other independently detected candidates.
                    det.Candidates = det.Candidates?.Where(candidate => candidate.Extension != "html").ToArray();
                    det.Alternatives = det.Alternatives?.Where(candidate => candidate.Extension != "html").ToArray();
                    det.IsDangerous = DangerousExtensions.IsDangerous("xml");
                }
                ApplyValidatedTextType(det, tryXmlSubtype ? declared! : "xml");
            }
            else if (ext == "xml")
            {
                // A failed subtype guess still needs ordinary XML validation on the original bytes.
                xmlBytes.Position = 0;
                var validation = ValidateXmlWellFormed(settings => System.Xml.XmlReader.Create(xmlBytes, settings), n, out var issue);
                RecordXmlValidation(det, validation, issue, budgetLimited: false);
            }
            return;
        }

        string sample;
        try { sample = DecodeTextSample(buffer, n, strict: validateJson); }
        catch (DecoderFallbackException)
        {
            if (knownJson)
            {
                det.ValidationStatus = "failed";
                det.ValidationIssues = new[] { "json:invalid-encoding" };
            }
            return;
        }
        if (string.IsNullOrWhiteSpace(sample)) return;

        if (validateJson)
        {
            bool jsonValid = JsonStructureValidator.TryValidate(sample, n, out bool jsonSkipped, allowScalar: tryDeclaredJson, newlineDelimited: jsonLines);
            if (jsonValid && (tryDeclaredJson || tryDeclaredLines))
            {
                ApplyValidatedTextType(det, jsonLines ? "ndjson" : "json");
            }
            if (!jsonValid)
            {
                if (!knownJson) return;
                if (jsonSkipped)
                {
                    MarkStructuredValidationSkipped(det, OperationSettings.JsonStructuralValidationEnabled ? "json:validation-limit" : "json:validation-disabled");
                    return;
                }
                det.Confidence = "Low";
                const string error = "json:validation-error";
                if (det.Reason?.IndexOf(error, StringComparison.Ordinal) is null or < 0)
                    det.Reason = AppendReason(det.Reason, error);
                det.ValidationStatus = "failed";
                if (det.Score.HasValue) det.Score = ScoreFromConfidence(det.Confidence);
            }
            else
            {
                det.ValidationStatus = "passed";
                det.ValidationIssues = Array.Empty<string>();
                if (!jsonLines && Signatures.TryGetGltfAssetVersion(Encoding.UTF8.GetBytes(sample), out var version))
                {
                    det.Extension = "gltf";
                    det.MimeType = "model/gltf+json";
                    det.Confidence = "Medium";
                    det.Reason = "gltf:json";
                    det.ReasonDetails = "gltf:asset-version-" + version + ";schema-not-validated";
                    det.Score = ScoreFromConfidence(det.Confidence);
                    det.Candidates = new[] { CreateCandidate(det) };
                    det.Alternatives = null;
                }
            }
            return;
        }

        // xml/admx/adml
        string? root = TryGetXmlRootName(sample);
        bool xmlComplete = complete || LooksLikeCompleteXml(sample, root);
        if (!xmlComplete)
        {
            if (budgetLimited && string.IsNullOrEmpty(det.ValidationStatus))
            {
                det.ValidationStatus = "skipped";
                det.ValidationIssues = new[] { "xml:validation-size-limit" };
            }
            return;
        }
        var xmlValidation = ValidateXmlWellFormed(sample, out var validationReason);
        RecordXmlValidation(det, xmlValidation, validationReason, budgetLimited);
    }

    private static void RecordXmlValidation(ContentTypeDetectionResult det, StructuredValidationOutcome xmlValidation, string? validationReason, bool budgetLimited)
    {
        if (xmlValidation != StructuredValidationOutcome.Passed)
        {
            det.Confidence = "Low";
            if (validationReason != null && det.Reason?.IndexOf(validationReason, StringComparison.Ordinal) is null or < 0)
                det.Reason = AppendReason(det.Reason, validationReason);
            det.ValidationIssues = validationReason == null ? Array.Empty<string>() : new[] { validationReason };
            det.ValidationStatus = xmlValidation switch
            {
                StructuredValidationOutcome.TimedOut => "timeout",
                StructuredValidationOutcome.Skipped => "skipped",
                StructuredValidationOutcome.Unavailable => "unavailable",
                _ => "failed"
            };
            if (det.Score.HasValue) det.Score = ScoreFromConfidence(det.Confidence);
        }
        else
        {
            det.ValidationStatus = budgetLimited ? "skipped" : "passed";
            det.ValidationIssues = budgetLimited ? new[] { "xml:validation-size-limit" } : Array.Empty<string>();
        }
    }

    private static void MarkStructuredValidationSkipped(ContentTypeDetectionResult det, string reason)
    {
        det.ValidationStatus = "skipped";
        det.ValidationIssues = new[] { reason };
    }

    private static void ApplyValidatedTextType(ContentTypeDetectionResult det, string extension)
    {
        string? existingMime = det.MimeType;
        int charsetStart = existingMime?.IndexOf("; charset=", StringComparison.OrdinalIgnoreCase) ?? -1;
        det.Extension = extension;
        det.MimeType = extension switch
        {
            "ndjson" => "application/x-ndjson",
            "cmtx" or "cmtl" or "tmplx" or "tmpll" or "dsml" => "application/xml",
            _ => "application/" + extension
        };
        if (charsetStart >= 0) det.MimeType += existingMime!.Substring(charsetStart);
        det.Confidence = "Medium";
        det.Reason = "text:" + extension;
        det.ReasonDetails = null;
        det.Score = ScoreFromConfidence(det.Confidence);
        det.ValidationStatus = "passed";
        det.ValidationIssues = Array.Empty<string>();
        det.Candidates = new[] { CreateCandidate(det) }.Concat(det.Candidates ?? Array.Empty<ContentTypeDetectionCandidate>()).ToArray();
    }

    private static string DecodeTextSample(byte[] buffer, int count, bool strict = false)
    {
        if (buffer == null || count <= 0) return string.Empty;
        int bomSkip = 0;
        System.Text.Encoding enc = System.Text.Encoding.UTF8;
        if (count >= 4 && buffer[0] == 0xFF && buffer[1] == 0xFE && buffer[2] == 0x00 && buffer[3] == 0x00)
        {
            enc = new System.Text.UTF32Encoding(false, true);
            bomSkip = 4;
        }
        else if (count >= 4 && buffer[0] == 0x00 && buffer[1] == 0x00 && buffer[2] == 0xFE && buffer[3] == 0xFF)
        {
            enc = new System.Text.UTF32Encoding(true, true);
            bomSkip = 4;
        }
        else if (count >= 2 && buffer[0] == 0xFF && buffer[1] == 0xFE)
        {
            enc = System.Text.Encoding.Unicode;
            bomSkip = 2;
        }
        else if (count >= 2 && buffer[0] == 0xFE && buffer[1] == 0xFF)
        {
            enc = System.Text.Encoding.BigEndianUnicode;
            bomSkip = 2;
        }
        else if (count >= 3 && buffer[0] == 0xEF && buffer[1] == 0xBB && buffer[2] == 0xBF)
        {
            enc = System.Text.Encoding.UTF8;
            bomSkip = 3;
        }
        else
        {
            int scan = Math.Min(count, 2048);
            int nulTotal = 0;
            int nulEven = 0;
            int nulOdd = 0;
            for (int i = 0; i < scan; i++)
            {
                if (buffer[i] == 0x00)
                {
                    nulTotal++;
                    if ((i & 1) == 0) nulEven++; else nulOdd++;
                }
            }
            if (nulTotal > 0 && ((double)nulTotal / scan) >= 0.2)
            {
                if (nulOdd > nulEven * 4) enc = System.Text.Encoding.Unicode;
                else if (nulEven > nulOdd * 4) enc = System.Text.Encoding.BigEndianUnicode;
            }
        }

        if (bomSkip >= count) return string.Empty;
        int len = count - bomSkip;
        if (len == 0) return string.Empty;
        if (strict)
            enc = Encoding.GetEncoding(enc.CodePage, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);
        return enc.GetString(buffer, bomSkip, len);
    }

    private static int ScoreFromConfidence(string? confidence)
    {
        if (string.Equals(confidence, "High", StringComparison.OrdinalIgnoreCase)) return 90;
        if (string.Equals(confidence, "Medium", StringComparison.OrdinalIgnoreCase)) return 70;
        if (string.Equals(confidence, "Low", StringComparison.OrdinalIgnoreCase)) return 50;
        return 40;
    }

    private static bool LooksLikeCompleteXml(string s, string? rootName)
    {
        if (string.IsNullOrWhiteSpace(s)) return false;
        var lower = s.ToLowerInvariant();
        if (!lower.Contains("</")) return false;
        if (!lower.TrimEnd().EndsWith(">")) return false;
        if (!string.IsNullOrEmpty(rootName))
        {
            var rootLower = rootName!.ToLowerInvariant();
            return lower.Contains("</" + rootLower);
        }
        return true;
    }

    private static string? TryGetXmlRootName(string s)
    {
        if (string.IsNullOrEmpty(s)) return null;
        int i = 0;
        while (i < s.Length)
        {
            int lt = s.IndexOf('<', i);
            if (lt < 0 || lt + 1 >= s.Length) return null;
            char next = s[lt + 1];
            if (next == '?' || next == '!')
            {
                int gt = s.IndexOf('>', lt + 2);
                if (gt < 0) return null;
                i = gt + 1;
                continue;
            }
            int start = lt + 1;
            while (start < s.Length && char.IsWhiteSpace(s[start])) start++;
            int end = start;
            while (end < s.Length && (char.IsLetterOrDigit(s[end]) || s[end] == ':' || s[end] == '_' || s[end] == '-')) end++;
            if (end > start) return s.Substring(start, end - start);
            i = lt + 1;
        }
        return null;
    }

    private static void MarkValidationUnavailable(ContentTypeDetectionResult detection)
    {
        detection.ValidationStatus = "unavailable";
        detection.ValidationIssues = new[] { "structured:validation-unavailable" };
        detection.Confidence = "Low";
        detection.Reason = AppendReason(detection.Reason, "structured:validation-unavailable");
    }

}
