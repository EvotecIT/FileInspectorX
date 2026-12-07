using System.Text.RegularExpressions;

namespace FileInspectorX;

internal static partial class Signatures
{
    private static readonly Regex CbsLogRecord = new(
        @"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},[ \t]+(?:info|warning|error)[ \t]+(?:cbs|csi|sxs)[ \t]+",
        RegexOptions.Multiline | RegexOptions.CultureInvariant);
    private static readonly Regex NetlogonRecord = new(
        @"^\d{2}/\d{2} \d{2}:\d{2}:\d{2} \[(?:misc|session|logon|critical|init)\] \[\d+\]",
        RegexOptions.Multiline | RegexOptions.CultureInvariant);
    private static readonly Regex ThreadLogRecord = new(
        @"^\[\d{2}:\d{2}:\d{2}\.\d{3}\] \[[ \t]*\d+\] \[(?:trace|debug|info|warn|error|fatal)[ \t]*\]",
        RegexOptions.Multiline | RegexOptions.CultureInvariant);

    private static bool TryDetectWindowsAdministrativeText(in TextContext ctx, out ContentTypeDetectionResult? result)
    {
        result = null;
        // Real Windows logs quote command names and source snippets. Keep explicit interpreter
        // directives ahead of the administrative signatures even if log records precede them.
        if (ctx.HeadLower.StartsWith("#!", StringComparison.Ordinal) || ctx.HeadLower.Contains("\n#!") ||
            ctx.BatCues || ctx.VbsCues) return false;

        if (ctx.DeclaredInf && (ctx.HeadLower.StartsWith("[unicode]\r\nunicode=yes\r\n", StringComparison.Ordinal) ||
             ctx.HeadLower.StartsWith("[unicode]\nunicode=yes\n", StringComparison.Ordinal)) &&
            ctx.HeadLower.Contains("\n[system access]"))
        {
            result = new ContentTypeDetectionResult
            {
                Extension = "inf", MimeType = "text/plain", Confidence = "Medium", Reason = "text:inf-gpo-security"
            };
            return true;
        }

        if (!ctx.DeclaredLog) return false;
        string prefix = ctx.HeadLower.Length <= 8192 ? ctx.HeadLower : ctx.HeadLower.Substring(0, 8192);
        string? kind = null;
        if (LogHeuristics.LooksLikeSetupApiDeviceLog(prefix)) kind = "setupapi";
        else if (prefix.StartsWith("=== verbose logging started:", StringComparison.Ordinal) &&
                 (prefix.Contains("\nmsi (s) (") || prefix.Contains("\nmsi (c) ("))) kind = "msi";
        else if (prefix.TrimStart('\r', '\n', '-').StartsWith("microsoft windows malicious software removal tool v", StringComparison.Ordinal) &&
                 prefix.Contains("\nstarted on ")) kind = "mrt";
        else if (HasRepeatedLogRecords(CbsLogRecord, prefix)) kind = "cbs";
        else if (HasRepeatedLogRecords(NetlogonRecord, prefix)) kind = "netlogon";
        else if (HasRepeatedLogRecords(ThreadLogRecord, prefix)) kind = "thread-trace";

        if (kind == null) return false;
        result = new ContentTypeDetectionResult
        {
            Extension = "log", MimeType = "text/plain", Confidence = "Medium",
            Reason = "text:log-windows-" + kind, ReasonDetails = "log:" + kind
        };
        return true;
    }

    private static bool HasRepeatedLogRecords(Regex record, string prefix)
    {
        var first = record.Match(prefix);
        return first.Success && first.Index == 0 && first.NextMatch().Success;
    }
}
