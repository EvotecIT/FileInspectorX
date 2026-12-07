using System.Globalization;

namespace FileInspectorX;

/// <summary>
/// Shared log-format heuristics used by both detection and analysis paths.
/// Expects lowercase input for string-based checks.
/// </summary>
internal static class LogHeuristics
{
    private static readonly string[] SlashDatedLogFormats = { "M/d/yyyy h:mm:ss tt", "d/M/yyyy h:mm:ss tt" };

    internal static bool LooksLikeSlashDatedLog(string text)
    {
        if (text.IndexOf('/') < 1) return false;

        bool foundEntry = false;
        using var reader = new StringReader(text);
        for (int inspected = 0; inspected < 8 && reader.ReadLine() is { } line; inspected++)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            int separator = line.IndexOf(": ", StringComparison.Ordinal);
            if (char.IsDigit(line[0]) && separator is >= 18 and <= 22 && separator + 2 < line.Length &&
                DateTime.TryParseExact(line.Substring(0, separator), SlashDatedLogFormats, CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
            {
                if (foundEntry) return true;
                foundEntry = true;
            }
            else if (!foundEntry || !char.IsWhiteSpace(line[0]))
                return false;
        }

        return false;
    }

    internal static bool LooksLikePathErrorLog(string lower)
    {
        if (string.IsNullOrWhiteSpace(lower)) return false;

        int pathErrorLines = 0;
        using var sr = new StringReader(lower);
        string? line;
        int inspected = 0;
        while (inspected < 80 && (line = sr.ReadLine()) != null)
        {
            inspected++;
            var l = line.Trim();
            if (l.Length == 0) continue;
            if (!LooksLikeWindowsPathErrorLine(l)) continue;
            pathErrorLines++;
            if (pathErrorLines >= 3) return true;
        }

        return false;
    }

    internal static bool LooksLikeDefenderTextLog(string lower, bool logCues)
    {
        bool hasMpcmd = lower.Contains("mpcmdrun");
        bool hasDefenderName = lower.Contains("windows defender") || lower.Contains("microsoft defender");
        bool hasProvider = lower.Contains("microsoft-windows-windows defender");
        bool hasAntivirus = lower.Contains("antivirus");
        bool hasAntimalware = lower.Contains("antimalware");
        bool hasThreat = lower.Contains("threat");
        bool hasRemediation = lower.Contains("remediation") || lower.Contains("quarantine");
        bool hasSecurityIntel = lower.Contains("security intelligence") || lower.Contains("signature version") || lower.Contains("engine version") || lower.Contains("platform version");
        bool eventExport = (lower.Contains("log name:") && lower.Contains("event id:")) ||
                           (lower.Contains("source:") && lower.Contains("task category:") && lower.Contains("level:"));
        // Heuristic weights: MpCmdRun/provider are high-signal (weight 2). Others are weight 1.
        // Thresholds tuned to avoid false positives from generic service logs.
        int cues = 0;
        if (hasMpcmd) cues += 2;
        if (hasProvider) cues += 2;
        if (hasDefenderName) cues++;
        if (hasAntivirus) cues++;
        if (hasAntimalware) cues++;
        if (hasThreat) cues++;
        if (hasRemediation) cues++;
        if (hasSecurityIntel) cues++;
        if (eventExport && (hasProvider || hasDefenderName)) cues += 2;

        // Require at least one strong marker to avoid "Defender service started" logs.
        bool strongMarker = hasProvider || hasAntivirus || hasAntimalware || hasSecurityIntel || eventExport;
        if (!strongMarker) return false;
        if (!logCues && !eventExport && !hasMpcmd && !hasProvider) return false;
        if (hasMpcmd) return cues >= 4;
        return cues >= 3;
    }

    internal static bool LooksLikeDnsLog(string lower)
    {
        if (!lower.Contains("dns server log")) return false;
        return lower.Contains("log file created at") || lower.Contains("packet");
    }

    internal static bool LooksLikeSetupApiDeviceLog(string lower)
    {
        const string header = "[device install log]";
        if (!lower.StartsWith(header, StringComparison.Ordinal) ||
            lower.Length <= header.Length || lower[header.Length] is not ('\r' or '\n'))
            return false;

        using var lines = new StringReader(lower);
        lines.ReadLine();
        bool hasOsVersion = false;
        bool hasArchitecture = false;
        for (int i = 0; i < 8 && lines.ReadLine() is { } line; i++)
        {
            string entry = line.TrimStart();
            hasOsVersion |= entry.StartsWith("os version =", StringComparison.Ordinal);
            hasArchitecture |= entry.StartsWith("architecture =", StringComparison.Ordinal);
            if (hasOsVersion && hasArchitecture) return true;
        }
        return false;
    }

    internal static bool LooksLikeAdConnectUpgradeLog(string lower) =>
        lower.StartsWith("azure ad connect upgrade verbose:", StringComparison.Ordinal) &&
        lower.Contains("sync engine auto upgrade starting:");

    internal static bool LooksLikePowerShellTranscript(string lower)
    {
        if (!lower.Contains("windows powershell transcript start")) return false;
        return lower.Contains("start time:") || lower.Contains("username:") || lower.Contains("machine:");
    }

    internal static bool LooksLikeFirewallLog(string lower)
    {
        bool hasSoftware = lower.Contains("#software: microsoft windows firewall") || lower.Contains("#software: windows firewall") || lower.Contains("microsoft windows firewall");
        if (!hasSoftware) return false;
        if (!lower.Contains("#fields:")) return false;
        return lower.Contains("date") && lower.Contains("time");
    }

    internal static bool LooksLikeNetlogonLog(string lower, bool logCues)
    {
        int netCount = CountOccurrences(lower, "netlogon", maxCount: 2);
        bool hasNetr = lower.Contains("netrlogon");
        bool hasSecure = lower.Contains("secure channel");
        bool hasSam = lower.Contains("sam logon");
        int cues = 0;
        if (logCues) cues++;
        if (netCount > 0) cues++;
        if (netCount >= 2) cues++;
        if (hasNetr) cues += 2;
        if (hasSecure) cues++;
        if (hasSam) cues++;
        return cues >= 3 || (cues >= 2 && (hasNetr || hasSecure || hasSam));
    }

    internal static bool LooksLikeEventViewerTextExport(string lower)
    {
        int labels = 0;
        if (lower.Contains("log name:")) labels++;
        if (lower.Contains("source:")) labels++;
        if (lower.Contains("event id:")) labels++;
        if (lower.Contains("task category:")) labels++;
        if (lower.Contains("level:")) labels++;
        if (lower.Contains("keywords:")) labels++;
        if (lower.Contains("user:")) labels++;
        if (lower.Contains("computer:")) labels++;
        if (lower.Contains("description:")) labels++;
        if (lower.Contains("date:")) labels++;
        return labels >= 3 && (lower.Contains("event id:") || lower.Contains("log name:"));
    }

    internal static bool LooksLikeDhcpLog(string lower)
    {
        if (!lower.Contains("#software: microsoft dhcp server")) return false;
        if (!lower.Contains("#fields:")) return false;
        return lower.Contains("#version:") || lower.Contains("#date:");
    }

    internal static bool LooksLikeExchangeMessageTrackingLog(string lower)
    {
        bool hasSoftware = lower.Contains("#software: microsoft exchange");
        bool hasLogType = lower.Contains("#log-type: message tracking log") || lower.Contains("message tracking log file");
        bool hasFields = lower.Contains("#fields:");
        if (!hasLogType || !hasFields) return false;
        return hasSoftware || lower.Contains("#version:");
    }

    internal static bool LooksLikeSqlErrorLog(string lower, bool logCues)
    {
        bool hasSql = lower.Contains("sql server");
        bool hasStarting = lower.Contains("sql server is starting");
        bool hasErrorlog = lower.Contains("errorlog");
        bool hasSpid = lower.Contains("spid");
        bool hasProcId = lower.Contains("server process id");
        int cues = 0;
        if (logCues) cues++;
        if (hasSql) cues++;
        if (hasStarting) cues++;
        if (hasErrorlog) cues++;
        if (hasSpid) cues++;
        if (hasProcId) cues++;
        if (!hasSql && !hasStarting) return false;
        if (!(hasSpid || hasProcId)) return false;
        return cues >= 2;
    }

    internal static bool LooksLikeNpsRadiusLog(string lower)
    {
        bool hasSoftware = lower.Contains("#software: microsoft internet authentication service") || lower.Contains("#software: microsoft network policy server");
        if (!hasSoftware) return false;
        if (!lower.Contains("#fields:")) return false;
        return lower.Contains("#version:") || lower.Contains("#date:");
    }

    internal static bool LooksLikeSqlAgentLog(string lower, bool logCues)
    {
        bool hasAgent = lower.Contains("sqlserveragent") || lower.Contains("sql server agent");
        if (!hasAgent) return false;
        int cues = 0;
        if (lower.Contains("sqlserveragent")) cues++;
        if (lower.Contains("startup") || lower.Contains("started") || lower.Contains("starting")) cues++;
        if (lower.Contains("version")) cues++;
        if (lower.Contains("job")) cues++;
        if (lower.Contains("service")) cues++;
        if (logCues) cues++;
        return cues >= 2;
    }

    private static int CountOccurrences(string hay, string needle, int maxCount)
    {
        int count = 0;
        int idx = 0;
        while (idx < hay.Length && count < maxCount)
        {
            idx = hay.IndexOf(needle, idx, StringComparison.Ordinal);
            if (idx < 0) break;
            count++;
            idx += needle.Length;
        }
        return count;
    }

    private static bool LooksLikeWindowsPathErrorLine(string line)
    {
        if (string.IsNullOrWhiteSpace(line)) return false;
        bool pathPrefix =
            (line.Length >= 3 && char.IsLetter(line[0]) && line[1] == ':' && (line[2] == '\\' || line[2] == '/')) ||
            line.StartsWith("\\\\", StringComparison.Ordinal);
        if (!pathPrefix) return false;

        int cpos = line.IndexOf(':', pathPrefix && line.Length >= 3 && line[1] == ':' ? 2 : 0);
        if (cpos < 0 || cpos >= line.Length - 1) return false;

        var tail = line.Substring(cpos + 1).TrimStart();
        if (tail.Length == 0) return false;

        return tail.StartsWith("access is denied", StringComparison.OrdinalIgnoreCase) ||
               tail.StartsWith("cannot find", StringComparison.OrdinalIgnoreCase) ||
               tail.StartsWith("the system cannot", StringComparison.OrdinalIgnoreCase) ||
               tail.StartsWith("permission denied", StringComparison.OrdinalIgnoreCase);
    }
}
