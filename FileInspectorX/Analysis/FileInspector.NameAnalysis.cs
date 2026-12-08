namespace FileInspectorX;

/// <summary>
/// Filename/path heuristics to flag suspicious traits (double extension, BiDi override, mismatch, etc.).
/// </summary>
public static partial class FileInspector
{
    private static NameIssues AnalyzeName(string path, ContentTypeDetectionResult? det)
    {
        var issues = NameIssues.None;
        try {
            var name = System.IO.Path.GetFileName(path);
            if (string.IsNullOrEmpty(name)) return issues;

            // Leading dot hidden
            if (name.Length > 1 && name[0] == '.' && name != "." && name != "..") issues |= NameIssues.LeadingDotHidden;

            // Suspicious whitespace
            if (char.IsWhiteSpace(name[0]) || char.IsWhiteSpace(name[name.Length - 1]) || name.Contains("  ")) issues |= NameIssues.SuspiciousWhitespace;

            // BiDi override/control characters (RLO/LRO/PDF etc.)
            foreach (var ch in name)
            {
                if (ch == '\u202A' || ch == '\u202B' || ch == '\u202D' || ch == '\u202E' || ch == '\u202C') { issues |= NameIssues.BiDiOverride; break; }
            }

            // Extension mismatch and double-extension
            var dot1 = name.LastIndexOf('.');
            if (dot1 > 0 && dot1 < name.Length - 1)
            {
                var ext = name.Substring(dot1 + 1).ToLowerInvariant();
                var baseNoExt = name.Substring(0, dot1);
                var dot0 = baseNoExt.LastIndexOf('.');
                if (dot0 > 0)
                {
                    // Only flag multiple dots when the segment before the extension is itself a file extension
                    // (report.pdf.exe), not a dotted product, version or label (Contoso.Agent.2.4.1.msi, report.final.csv).
                    var inner = baseNoExt.Substring(dot0 + 1);
                    if (LooksLikeEmbeddedExtensionToken(inner) &&
                        !(LooksLikeIdentifierSegment(inner) && IsLibraryExtension(ext)) &&
                        !IsCompoundArchiveExtension(inner, ext) &&
                        !LooksLikeBenignVersionedName(baseNoExt) &&
                        !LooksLikeCrashDumpArtifactName(baseNoExt, ext))
                        issues |= NameIssues.DoubleExtension;
                }
                if (det != null && !string.IsNullOrEmpty(det.Extension))
                {
                    var cmp = CompareDeclared(ext, det);
                    if (cmp.Mismatch) issues |= NameIssues.ExtensionMismatch;
                }
            }
        } catch { }
        return issues;
    }

    private static bool LooksLikeBenignVersionedName(string baseNoExt)
    {
        if (string.IsNullOrWhiteSpace(baseNoExt)) return false;
        var parts = baseNoExt.Split(new[] { '.' }, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2) return false;

        bool sawVersionLike = false;
        for (int i = 1; i < parts.Length; i++)
        {
            var part = parts[i].Trim();
            if (string.IsNullOrEmpty(part)) return false;
            if (LooksLikeEmbeddedExtensionToken(part)) return false;
            if (!IsVersionLikeNameToken(part)) return false;
            sawVersionLike = true;
        }

        return sawVersionLike;
    }

    private static bool LooksLikeEmbeddedExtensionToken(string segment)
    {
        var normalized = NormalizeExtension(segment);
        if (string.IsNullOrEmpty(normalized)) return false;
        var key = normalized!;
        if (DangerousExtensions.IsDangerous(key)) return true;
        if (LureDocumentExtensions.Contains(key)) return true;
        if (MimeMaps.Default.ContainsKey(key)) return true;
        return ExtraMime.Crypto.ContainsKey(key);
    }

    // Namespace-style segments in library names (System.Net.Http.Json.dll, OfficeIMO.Html.dll, DbaClientX.SQLite.dll)
    // are capitalised words. Libraries and modules are not opened by double-click, so a lure such as Invoice.Pdf.exe
    // is still flagged.
    private static bool LooksLikeIdentifierSegment(string segment)
        => segment.Length > 1 && char.IsUpper(segment[0]) && segment.Skip(1).Any(char.IsLower);

    private static bool IsLibraryExtension(string ext)
        => ext is "dll" or "winmd" or "pdb" or "xml" or "json" or "psm1" or "psd1" or "ps1xml" or "cdxml" or "nupkg" or "config" or "resources";

    // Document and media types used as the visible part of a lure name, including formats the MIME map does not list.
    private static readonly HashSet<string> LureDocumentExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        "pdf", "rtf", "eml", "msg", "one", "txt", "csv", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm",
        "odt", "ods", "odp", "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "heic", "mp3", "mp4", "wav", "mov", "avi",
        "zip", "rar", "7z", "iso", "img", "htm", "html", "xml", "json", "log", "md"
    };

    private static bool IsCompoundArchiveExtension(string inner, string ext)
        => inner.Equals("tar", StringComparison.OrdinalIgnoreCase) &&
           ext is "gz" or "bz2" or "xz" or "zst" or "lz" or "lzma" or "z";

    private static bool IsVersionLikeNameToken(string segment)
    {
        bool hasDigit = false;
        for (int i = 0; i < segment.Length; i++)
        {
            char c = segment[i];
            if (char.IsDigit(c)) hasDigit = true;
            if (!(char.IsLetterOrDigit(c) || c == '_' || c == '-')) return false;
        }
        return hasDigit;
    }

    private static bool LooksLikeCrashDumpArtifactName(string baseNoExt, string ext)
    {
        if (string.IsNullOrWhiteSpace(baseNoExt) || string.IsNullOrWhiteSpace(ext))
            return false;

        if (!ext.Equals("dmp", StringComparison.OrdinalIgnoreCase) &&
            !ext.Equals("mdmp", StringComparison.OrdinalIgnoreCase) &&
            !ext.Equals("hdmp", StringComparison.OrdinalIgnoreCase))
            return false;

        var normalized = baseNoExt.Trim();
        bool protectedSuffix = normalized.EndsWith(".protected", StringComparison.OrdinalIgnoreCase);
        if (protectedSuffix)
            normalized = normalized.Substring(0, normalized.Length - ".protected".Length);

        var parts = normalized.Split(new[] { '.' }, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 3)
            return false;

        var pidPart = parts[parts.Length - 1];
        if (!pidPart.All(char.IsDigit))
            return false;

        var embeddedExt = NormalizeExtension(parts[parts.Length - 2]);
        if (string.IsNullOrWhiteSpace(embeddedExt))
            return false;

        return string.Equals(embeddedExt, "exe", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(embeddedExt, "dll", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(embeddedExt, "sys", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(embeddedExt, "com", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(embeddedExt, "scr", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(embeddedExt, "cpl", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(embeddedExt, "drv", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(embeddedExt, "ocx", StringComparison.OrdinalIgnoreCase);
    }
}
