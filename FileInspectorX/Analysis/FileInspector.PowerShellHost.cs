using System.Text;

namespace FileInspectorX;

public static partial class FileInspector
{
    private const int PowerShellHostReadCap = 8 * 1024 * 1024;
    private const int PowerShellHostTextCap = 512 * 1024;

    // .NET programs that host PowerShell (PS2EXE-style wrappers and similar tools) keep their script in the
    // assembly's user strings, often base64-encoded. The script rules run over that text so the wrapper is
    // judged by the script it carries.
    private static void AnalyzePowerShellHost(InspectionInput input, FileAnalysis res)
    {
        if ((res.Flags & ContentFlags.PeIsDotNet) == 0 || !OperationSettings.SecurityScanScripts) return;
        try
        {
            byte[] buf;
            int n;
            bool truncated;
            using (var fs = input.OpenRead())
            {
                buf = new byte[(int)Math.Min(fs.Length, PowerShellHostReadCap)];
                n = ReadAvailable(fs, buf, 0, buf.Length);
                truncated = fs.Length > PowerShellHostReadCap;
            }
            if (n <= 0 || IndexOfAscii(buf, n, "System.Management.Automation") < 0) return;

            var findings = new List<string>(res.SecurityFindings ?? Array.Empty<string>());
            if (!findings.Contains("dotnet:powershell-host")) findings.Add("dotnet:powershell-host");

            var text = new StringBuilder();
            foreach (var value in ExtractUtf16Strings(buf, n, minChars: 6))
            {
                if (text.Length >= PowerShellHostTextCap) { truncated = true; break; }
                text.AppendLine(value);
                var decoded = TryDecodeBase64Text(value);
                if (decoded != null) text.AppendLine(decoded);
            }

            foreach (var finding in SecurityHeuristics.AssessScriptFromText(text.ToString(), declaredExt: null, includeSecrets: false))
            {
                if (!findings.Contains(finding, StringComparer.OrdinalIgnoreCase)) findings.Add(finding);
            }
            res.SecurityFindings = findings;
            if (truncated) MarkPowerShellHostIncomplete(res, "pe:powershell-host-scan-limited");
        }
        catch (Exception exception) when (exception is not OutOfMemoryException and not OperationCanceledException)
        {
            MarkPowerShellHostIncomplete(res, "pe:powershell-host-read-failed");
        }
    }

    // Part of the embedded script was not scanned, so an Allow would rest on partial evidence.
    private static void MarkPowerShellHostIncomplete(FileAnalysis res, string issue)
    {
        res.AnalysisComplete = false;
        res.AnalysisIssues = MergeAnalysisIssues(res.AnalysisIssues, new[] { issue });
    }

    private static int IndexOfAscii(byte[] buf, int length, string value)
    {
        var needle = Encoding.ASCII.GetBytes(value);
        for (int i = 0; i + needle.Length <= length; i++)
        {
            int j = 0;
            while (j < needle.Length && buf[i + j] == needle[j]) j++;
            if (j == needle.Length) return i;
        }
        return -1;
    }

    // Printable UTF-16LE runs at either byte alignment, as stored in the #US heap.
    private static IEnumerable<string> ExtractUtf16Strings(byte[] buf, int length, int minChars)
    {
        var current = new StringBuilder();
        for (int alignment = 0; alignment < 2; alignment++)
        {
            current.Clear();
            for (int i = alignment; i + 1 < length; i += 2)
            {
                char c = (char)(buf[i] | (buf[i + 1] << 8));
                // Printable ASCII plus Latin letters with accents, so a script with names like "Résumé" stays in one piece.
                if (c is >= ' ' and <= '~' or '\t' or '\r' or '\n' or >= '\u00A0' and <= '\u024F')
                {
                    current.Append(c);
                    continue;
                }
                if (current.Length >= minChars) yield return current.ToString();
                current.Clear();
            }
            if (current.Length >= minChars) yield return current.ToString();
        }
    }

    private static string? TryDecodeBase64Text(string value)
    {
        var candidate = value.Trim();
        if (candidate.Length < 24 || candidate.Length % 4 != 0) return null;
        foreach (var c in candidate)
            if (!(char.IsLetterOrDigit(c) || c is '+' or '/' or '=')) return null;
        byte[] bytes;
        try { bytes = Convert.FromBase64String(candidate); } catch { return null; }
        // PowerShell -EncodedCommand is UTF-16LE; embedded scripts are usually UTF-8.
        bool utf16 = bytes.Length >= 4 && bytes[1] == 0 && bytes[3] == 0;
        var decoded = utf16 ? Encoding.Unicode.GetString(bytes) : Encoding.UTF8.GetString(bytes);
        // Text in any script, accented or not; bytes that are not valid text decode to control or replacement characters.
        int printable = decoded.Count(ch => ch is '\t' or '\r' or '\n' || (!char.IsControl(ch) && ch != '\uFFFD' && !char.IsSurrogate(ch)));
        return decoded.Length > 0 && printable * 10 >= decoded.Length * 9 ? decoded : null;
    }
}
