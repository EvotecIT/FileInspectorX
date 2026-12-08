using System.Text;

namespace FileInspectorX;

public static partial class FileInspector
{
    private const int PowerShellHostReadCap = 64 * 1024 * 1024;
    private const long PowerShellHostSearchCap = 512L * 1024 * 1024;
    private const string PowerShellAssemblyName = "System.Management.Automation";
    private const int PowerShellHostTextCap = 512 * 1024;

    // .NET programs that host PowerShell (PS2EXE-style wrappers and similar tools) keep their script in the
    // assembly's user strings, often base64-encoded. The script rules run over that text so the wrapper is
    // judged by the script it carries.
    private static void AnalyzePowerShellHost(InspectionInput input, FileAnalysis res)
    {
        if ((res.Flags & ContentFlags.PeIsDotNet) == 0 || !OperationSettings.SecurityScanScripts) return;
        try
        {
            // The assembly reference can sit anywhere in a large program, so search the whole file before deciding.
            bool referencesPowerShell, searchComplete;
            using (var fs = input.OpenRead())
                referencesPowerShell = StreamContainsAscii(fs, PowerShellAssemblyName, PowerShellHostSearchCap, out searchComplete);
            if (!referencesPowerShell)
            {
                if (!searchComplete) MarkPowerShellHostIncomplete(res, "pe:powershell-host-scan-limited");
                return;
            }

            byte[] buf;
            int n;
            bool truncated;
            using (var fs = input.OpenRead())
            {
                buf = new byte[(int)Math.Min(fs.Length, PowerShellHostReadCap)];
                n = ReadAvailable(fs, buf, 0, buf.Length);
                truncated = fs.Length > PowerShellHostReadCap;
            }

            var findings = new List<string>(res.SecurityFindings ?? Array.Empty<string>());
            if (!findings.Contains("dotnet:powershell-host")) findings.Add("dotnet:powershell-host");

            var text = new StringBuilder();
            // Every string and every decoded run counts against one text budget, checked before it is appended or decoded.
            foreach (var extracted in ExtractUtf16Strings(buf, n, minChars: 6, maxChars: PowerShellHostTextCap))
            {
                var remaining = PowerShellHostTextCap - text.Length;
                if (remaining <= 0) { truncated = true; break; }
                var value = extracted.Length > remaining ? extracted.Substring(0, remaining) : extracted;
                if (value.Length < extracted.Length) truncated = true;
                text.AppendLine(value);
                var decodedRuns = DecodeBase64Runs(value, out var timedOut);
                if (timedOut) truncated = true;
                foreach (var decoded in decodedRuns)
                {
                    remaining = PowerShellHostTextCap - text.Length;
                    if (remaining <= 0) { truncated = true; break; }
                    if (decoded.Length > remaining) truncated = true;
                    text.AppendLine(decoded.Length > remaining ? decoded.Substring(0, remaining) : decoded);
                }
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

    private static bool StreamContainsAscii(Stream stream, string value, long limit, out bool complete)
    {
        var buffer = new byte[1024 * 1024 + value.Length];
        int carry = 0;
        long read = 0;
        while (read < limit)
        {
            int got = ReadAvailable(stream, buffer, carry, (int)Math.Min(buffer.Length - carry, limit - read));
            if (got <= 0) { complete = true; return false; }
            read += got;
            int length = carry + got;
            if (IndexOfAscii(buffer, length, value) >= 0) { complete = true; return true; }
            carry = Math.Min(value.Length - 1, length);
            Buffer.BlockCopy(buffer, length - carry, buffer, 0, carry);
        }
        complete = stream.CanSeek ? read >= stream.Length : stream.ReadByte() < 0;
        return false;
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
    private static IEnumerable<string> ExtractUtf16Strings(byte[] buf, int length, int minChars, int maxChars)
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
                    if (current.Length >= maxChars) { yield return current.ToString(); current.Clear(); }
                    continue;
                }
                if (current.Length >= minChars) yield return current.ToString();
                current.Clear();
            }
            if (current.Length >= minChars) yield return current.ToString();
        }
    }

    // 16 characters plus padding is the shortest run worth decoding; TryDecodeBase64Text enforces 24 with padding.
    private static readonly System.Text.RegularExpressions.Regex Base64Run = new(
        "[A-Za-z0-9+/]{16,}={0,2}", System.Text.RegularExpressions.RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));

    // Base64 runs inside an extracted string. A #US entry's length prefix can read as a letter next to the payload
    // (0x41 is "A", 0x81 0x01 is U+0181), so a run whose length is not a multiple of four is also tried without
    // its first characters. A match timeout keeps what was decoded and reports the scan as limited.
    private static List<string> DecodeBase64Runs(string value, out bool timedOut)
    {
        var results = new List<string>();
        timedOut = false;
        try
        {
            for (var run = Base64Run.Match(value); run.Success; run = run.NextMatch())
            {
                var candidate = run.Value;
                var decoded = TryDecodeBase64Text(candidate);
                if (decoded == null && candidate.Length % 4 != 0) decoded = TryDecodeBase64Text(candidate.Substring(candidate.Length % 4));
                if (decoded != null) results.Add(decoded);
            }
        }
        catch (System.Text.RegularExpressions.RegexMatchTimeoutException)
        {
            timedOut = true;
        }
        return results;
    }

    private static string? TryDecodeBase64Text(string value)
    {
        var candidate = value.Trim();
        if (candidate.Length < 24 || candidate.Length % 4 != 0) return null;
        foreach (var c in candidate)
            if (!(c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' || c is '+' or '/' or '=')) return null;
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
