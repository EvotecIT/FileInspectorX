using System.Xml;

namespace FileInspectorX;

public static partial class FileInspector
{
    private const long MaxStructuredValidationBytes = 100L * 1024L * 1024L;

    // The configured size limit for full XML well-formedness checks, never above the ceiling.
    private static long XmlValidationMaxBytes
    {
        get
        {
            long configured = OperationSettings.XmlWellFormednessMaxBytes;
            return configured <= 0 || configured > MaxStructuredValidationBytes ? MaxStructuredValidationBytes : configured;
        }
    }

    // Full validation differs from the signature scorer's quick XML-root probe.
    // contentLength bounds the characters the reader may produce: no encoding yields more characters than bytes.
    private static StructuredValidationOutcome ValidateXmlWellFormed(Func<XmlReaderSettings, XmlReader> openReader, long contentLength, out string? issue,
        bool genericXmlOnly = false, (string Name, string NamespaceUri)? requiredRoot = null, bool requireConnectSchema = false)
    {
        issue = "xml:validation-error";
        try
        {
            var settings = new XmlReaderSettings {
                DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null,
                MaxCharactersInDocument = Math.Min(MaxStructuredValidationBytes, Math.Max(1024L, contentLength)),
                MaxCharactersFromEntities = 1024
            };
            long timeoutTicks = TimeoutHelpers.GetTimeoutTicks(Math.Max(0, OperationSettings.XmlWellFormednessTimeoutMs));
            var timer = timeoutTicks > 0 ? System.Diagnostics.Stopwatch.StartNew() : null;
            using var reader = openReader(settings);
            bool hasRoot = false;
            bool hasConnectDirectorySchema = false;
            while (reader.Read())
            {
                InspectionOperation.CheckCancellation();
                if (TimeoutHelpers.IsExpired(timer, timeoutTicks))
                { issue = "xml:validation-timeout"; return StructuredValidationOutcome.TimedOut; }
                if (genericXmlOnly && reader.NodeType == XmlNodeType.ProcessingInstruction && reader.Name == "xml-stylesheet")
                    return StructuredValidationOutcome.Failed;
                if (reader.NodeType == XmlNodeType.Element)
                {
                    if (!hasRoot && requiredRoot is { } root &&
                        (reader.LocalName != root.Name || reader.NamespaceURI != root.NamespaceUri))
                        return StructuredValidationOutcome.Failed;
                    if (genericXmlOnly && !hasRoot && IsSpecializedMarkupRoot(reader))
                        return StructuredValidationOutcome.Failed;
                    if (requireConnectSchema && !hasConnectDirectorySchema && reader.Depth <= 2)
                    {
                        const string dsmlNamespace = "http://www.dsml.org/DSML";
                        var expected = reader.Depth switch
                        {
                            0 => ("schema", string.Empty),
                            1 => ("dsml", dsmlNamespace),
                            _ => ("directory-schema", dsmlNamespace)
                        };
                        if (reader.LocalName != expected.Item1 || reader.NamespaceURI != expected.Item2)
                            return StructuredValidationOutcome.Failed;
                        hasConnectDirectorySchema = reader.Depth == 2;
                    }
                    hasRoot = true;
                    if (reader.Depth > 256)
                    { issue = "xml:validation-depth-limit"; return StructuredValidationOutcome.Skipped; }
                }
            }
            if (!hasRoot || requireConnectSchema && !hasConnectDirectorySchema) return StructuredValidationOutcome.Failed;
            issue = null;
            return StructuredValidationOutcome.Passed;
        }
        catch (XmlException) { return StructuredValidationOutcome.Failed; }
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
        { issue = "xml:validation-unavailable"; return StructuredValidationOutcome.Unavailable; }
    }

    private static bool IsSpecializedMarkupRoot(XmlReader reader) =>
        reader.NamespaceURI is "http://www.w3.org/1999/xhtml" or "http://www.w3.org/2000/svg" or "http://www.w3.org/1999/XSL/Transform" ||
        string.Equals(reader.LocalName, "html", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(reader.LocalName, "svg", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(reader.LocalName, "script", StringComparison.OrdinalIgnoreCase);
}
