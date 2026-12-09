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

    private static void TryValidateStructuredText(Stream? stream, ContentTypeDetectionResult? det, bool skipAdmxAdml, string? declaredExtension = null)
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

        using var timing = InspectionOperation.Current?.Measure(InspectionStage.StructuredValidation);
        long len;
        try { len = stream.Length; }
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
        {
            MarkValidationUnavailable(det);
            return;
        }
        if (len <= 0) return;

        long pos = 0;
        try { pos = stream.Position; } catch { pos = 0; }
        try
        {
            if (validateJson)
                ValidateJsonText(stream, det, len, knownJson, tryDeclaredJson, tryDeclaredLines, jsonLines);
            else
                ValidateXmlText(stream, det, len, ext, declared, rdfXml, tryXmlWithoutDeclaration, tryXmlSubtype, tryAmbiguousHtmlAsXml, policyRoot, tryConnectSchema);
        }
        finally
        {
            try { stream.Seek(pos, SeekOrigin.Begin); } catch { /* ignore */ }
        }
    }

    // XML is checked by streaming the whole content through XmlReader, bounded by the XML
    // validation size limit rather than the detection read budget, so large files get the
    // same verdict as small ones.
    private static void ValidateXmlText(Stream stream, ContentTypeDetectionResult det, long len, string ext, string? declared, bool rdfXml,
        bool tryXmlWithoutDeclaration, bool tryXmlSubtype, bool tryAmbiguousHtmlAsXml,
        (string Name, string NamespaceUri)? policyRoot, bool tryConnectSchema)
    {
        bool knownXml = rdfXml || ext is "xml" or "admx" or "adml";
        if (len > XmlValidationMaxBytes)
        {
            // A refinement guess needs complete proof; a known XML type keeps its type but is not validated.
            if (knownXml) MarkStructuredValidationSkipped(det, "xml:validation-size-limit");
            return;
        }

        StructuredValidationOutcome Validate(Func<System.Xml.XmlReaderSettings, System.Xml.XmlReader> open, out string? issue,
            bool genericXmlOnly = false, (string Name, string NamespaceUri)? requiredRoot = null, bool requireConnectSchema = false)
        {
            stream.Seek(0, SeekOrigin.Begin);
            return ValidateXmlWellFormed(open, len, out issue, genericXmlOnly, requiredRoot, requireConnectSchema);
        }

        try
        {
            if (rdfXml)
            {
                var validation = Validate(settings => System.Xml.XmlReader.Create(stream, settings), out var issue,
                    requiredRoot: ("RDF", Signatures.RdfXmlNamespace));
                RecordXmlValidation(det, validation, issue);
                return;
            }

            if (tryXmlWithoutDeclaration || tryXmlSubtype)
            {
                // Bytes go straight to XmlReader so it applies the BOM, the declared encoding and strict decoding.
                if (Validate(settings => System.Xml.XmlReader.Create(stream, settings), out _, genericXmlOnly: true,
                        requiredRoot: policyRoot, requireConnectSchema: tryConnectSchema) == StructuredValidationOutcome.Passed)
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
                    var validation = Validate(settings => System.Xml.XmlReader.Create(stream, settings), out var issue);
                    RecordXmlValidation(det, validation, issue);
                }
                return;
            }

            // Content already detected as XML is decoded the way detection read it, so an
            // inaccurate encoding declaration does not fail an otherwise readable document.
            stream.Seek(0, SeekOrigin.Begin);
            byte[] head = new byte[(int)Math.Min(len, 2048)];
            int headCount = ReadAvailable(stream, head, 0, head.Length);
            var encoding = DetectSampleEncoding(head, headCount, out int bomSkip);
            var xmlValidation = Validate(settings =>
            {
                stream.Seek(bomSkip, SeekOrigin.Begin);
                var text = new StreamReader(stream, encoding, detectEncodingFromByteOrderMarks: false, bufferSize: 81920, leaveOpen: true);
                settings.CloseInput = true;
                return System.Xml.XmlReader.Create(text, settings);
            }, out var validationReason);
            RecordXmlValidation(det, xmlValidation, validationReason);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
        {
            if (knownXml) MarkValidationUnavailable(det);
        }
    }

    // JSON validation works on decoded text, so it reads the content into memory up to the JSON validation size limit.
    private static void ValidateJsonText(Stream stream, ContentTypeDetectionResult det, long len,
        bool knownJson, bool tryDeclaredJson, bool tryDeclaredLines, bool jsonLines)
    {
        long cap = OperationSettings.JsonStructuralValidationMaxBytes > 0
            ? Math.Min(OperationSettings.JsonStructuralValidationMaxBytes, MaxStructuredValidationBytes)
            : MaxStructuredValidationBytes;
        if (len > cap)
        {
            if (knownJson) MarkStructuredValidationSkipped(det, "json:validation-size-limit");
            return;
        }

        byte[] buffer = new byte[(int)len];
        int n;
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
        if (n < len)
        {
            if (knownJson) MarkStructuredValidationSkipped(det, "json:validation-incomplete");
            return;
        }

        string sample;
        try { sample = DecodeTextSample(buffer, n, strict: true); }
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
    }

    private static void RecordXmlValidation(ContentTypeDetectionResult det, StructuredValidationOutcome xmlValidation, string? validationReason)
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
            det.ValidationStatus = "passed";
            det.ValidationIssues = Array.Empty<string>();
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
        var enc = DetectSampleEncoding(buffer, count, out int bomSkip);
        if (bomSkip >= count) return string.Empty;
        int len = count - bomSkip;
        if (len == 0) return string.Empty;
        if (strict)
            enc = Encoding.GetEncoding(enc.CodePage, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);
        return enc.GetString(buffer, bomSkip, len);
    }

    // Picks the text encoding from a byte order mark, or from the NUL pattern of BOM-less UTF-16; UTF-8 otherwise.
    private static Encoding DetectSampleEncoding(byte[] buffer, int count, out int bomSkip)
    {
        bomSkip = 0;
        if (count >= 4 && buffer[0] == 0xFF && buffer[1] == 0xFE && buffer[2] == 0x00 && buffer[3] == 0x00)
        {
            bomSkip = 4;
            return new UTF32Encoding(false, true);
        }
        if (count >= 4 && buffer[0] == 0x00 && buffer[1] == 0x00 && buffer[2] == 0xFE && buffer[3] == 0xFF)
        {
            bomSkip = 4;
            return new UTF32Encoding(true, true);
        }
        if (count >= 2 && buffer[0] == 0xFF && buffer[1] == 0xFE)
        {
            bomSkip = 2;
            return Encoding.Unicode;
        }
        if (count >= 2 && buffer[0] == 0xFE && buffer[1] == 0xFF)
        {
            bomSkip = 2;
            return Encoding.BigEndianUnicode;
        }
        if (count >= 3 && buffer[0] == 0xEF && buffer[1] == 0xBB && buffer[2] == 0xBF)
        {
            bomSkip = 3;
            return Encoding.UTF8;
        }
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
            if (nulOdd > nulEven * 4) return Encoding.Unicode;
            if (nulEven > nulOdd * 4) return Encoding.BigEndianUnicode;
        }
        return Encoding.UTF8;
    }

    private static int ScoreFromConfidence(string? confidence)
    {
        if (string.Equals(confidence, "High", StringComparison.OrdinalIgnoreCase)) return 90;
        if (string.Equals(confidence, "Medium", StringComparison.OrdinalIgnoreCase)) return 70;
        if (string.Equals(confidence, "Low", StringComparison.OrdinalIgnoreCase)) return 50;
        return 40;
    }

    private static void MarkValidationUnavailable(ContentTypeDetectionResult detection)
    {
        detection.ValidationStatus = "unavailable";
        detection.ValidationIssues = new[] { "structured:validation-unavailable" };
        detection.Confidence = "Low";
        detection.Reason = AppendReason(detection.Reason, "structured:validation-unavailable");
    }

}
