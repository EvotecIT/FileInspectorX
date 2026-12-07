namespace FileInspectorX;

/// <summary>
/// Lightweight structural validation for JSON text.
/// </summary>
internal static class JsonStructureValidator
{
    internal static bool TryValidate(string s, int byteCount, out bool skipped, bool allowScalar = false, bool newlineDelimited = false)
    {
        skipped = false;
        if (string.IsNullOrWhiteSpace(s)) return false;
        if (!OperationSettings.JsonStructuralValidationEnabled)
        {
            skipped = true;
            if (OperationSettings.DetectionLogCandidates)
                Settings.Logger.WriteDebug("json:validate skipped (disabled)");
            return false;
        }
        int max = OperationSettings.JsonStructuralValidationMaxBytes;
        if (max > 0)
        {
            int size = byteCount > 0 ? byteCount : s.Length;
            if (size > max)
            {
                skipped = true;
                if (OperationSettings.DetectionLogCandidates)
                    Settings.Logger.WriteDebug($"json:validate skipped (size {size} > {max})");
                return false;
            }
        }
        int timeoutMs = OperationSettings.JsonStructuralValidationTimeoutMs;
        long timeoutTicks = TimeoutHelpers.GetTimeoutTicks(timeoutMs);
        System.Diagnostics.Stopwatch? sw = timeoutTicks > 0 ? System.Diagnostics.Stopwatch.StartNew() : null;
        bool ok = newlineDelimited
            ? TryValidateLines(s, sw, timeoutTicks, out bool timedOut)
            : TryValidateCore(s, sw, timeoutTicks, out timedOut, allowScalar);
        if (timedOut)
        {
            skipped = true;
            if (OperationSettings.DetectionLogCandidates)
                Settings.Logger.WriteDebug("json:validate skipped (timeout)");
            return false;
        }
        if (!ok && OperationSettings.DetectionLogCandidates)
            Settings.Logger.WriteDebug("json:validate failed");
        return ok;
    }

    private static bool TryValidateLines(string text, System.Diagnostics.Stopwatch? timer, long timeoutTicks, out bool timedOut)
    {
        timedOut = false;
        using var lines = new StringReader(text);
        bool hasRecord = false;
        while (lines.ReadLine() is { } line)
        {
            InspectionOperation.CheckCancellation();
            if (TimeoutHelpers.IsExpired(timer, timeoutTicks))
            {
                timedOut = true;
                return false;
            }
            if (line.Trim(' ', '\t').Length == 0) continue;
            if (!TryValidateCore(line, timer, timeoutTicks, out timedOut, allowScalar: true)) return false;
            hasRecord = true;
        }
        return hasRecord;
    }

    internal static bool TryValidateCoreForTest(string s, System.Diagnostics.Stopwatch? sw, long timeoutTicks, out bool timedOut)
        => TryValidateCore(s, sw, timeoutTicks, out timedOut);

    private static bool TryValidateCore(string s, System.Diagnostics.Stopwatch? sw, long timeoutTicks, out bool timedOut, bool allowScalar = false)
    {
        timedOut = false;
        string text = s.Trim(' ', '\t', '\r', '\n');
        if (text.Length == 0) return false;
        if (!allowScalar && text[0] != '{' && text[0] != '[') return false;

        int i = 0;
        SkipWhitespace(ref i, text, sw, timeoutTicks, ref timedOut);
        if (timedOut) return false;
        if (!ParseValue(ref i, text, sw, timeoutTicks, 0, ref timedOut)) return false;
        SkipWhitespace(ref i, text, sw, timeoutTicks, ref timedOut);
        return !timedOut && i == text.Length;
    }

    private static void SkipWhitespace(ref int i, string text, System.Diagnostics.Stopwatch? sw, long timeoutTicks, ref bool timedOut)
    {
        while (i < text.Length)
        {
            if ((i & 0x3FF) == 0 && TimeoutHelpers.IsExpired(sw, timeoutTicks))
            {
                timedOut = true;
                return;
            }

            char c = text[i];
            if (c != ' ' && c != '\t' && c != '\r' && c != '\n') break;
            i++;
        }
    }

    private static bool ParseValue(ref int i, string text, System.Diagnostics.Stopwatch? sw, long timeoutTicks, int depth, ref bool timedOut)
    {
        SkipWhitespace(ref i, text, sw, timeoutTicks, ref timedOut);
        if (timedOut || i >= text.Length) return false;

        switch (text[i])
        {
            case '{':
                return depth < OperationSettings.JsonStructuralValidationMaxDepth &&
                       ParseObject(ref i, text, sw, timeoutTicks, depth + 1, ref timedOut);
            case '[':
                return depth < OperationSettings.JsonStructuralValidationMaxDepth &&
                       ParseArray(ref i, text, sw, timeoutTicks, depth + 1, ref timedOut);
            case '"':
                return ParseString(ref i, text, sw, timeoutTicks, ref timedOut);
            case 't':
                return ConsumeLiteral(ref i, text, "true");
            case 'f':
                return ConsumeLiteral(ref i, text, "false");
            case 'n':
                return ConsumeLiteral(ref i, text, "null");
            default:
                return ParseNumber(ref i, text);
        }
    }

    private static bool ParseObject(ref int i, string text, System.Diagnostics.Stopwatch? sw, long timeoutTicks, int depth, ref bool timedOut)
    {
        i++;
        SkipWhitespace(ref i, text, sw, timeoutTicks, ref timedOut);
        if (timedOut || i > text.Length) return false;
        if (i < text.Length && text[i] == '}')
        {
            i++;
            return true;
        }

        while (i < text.Length)
        {
            if (!ParseString(ref i, text, sw, timeoutTicks, ref timedOut)) return false;
            SkipWhitespace(ref i, text, sw, timeoutTicks, ref timedOut);
            if (timedOut || i >= text.Length || text[i] != ':') return false;
            i++;
            if (!ParseValue(ref i, text, sw, timeoutTicks, depth, ref timedOut)) return false;
            SkipWhitespace(ref i, text, sw, timeoutTicks, ref timedOut);
            if (timedOut || i >= text.Length) return false;
            if (text[i] == '}')
            {
                i++;
                return true;
            }
            if (text[i] != ',') return false;
            i++;
            SkipWhitespace(ref i, text, sw, timeoutTicks, ref timedOut);
            if (timedOut) return false;
        }

        return false;
    }

    private static bool ParseArray(ref int i, string text, System.Diagnostics.Stopwatch? sw, long timeoutTicks, int depth, ref bool timedOut)
    {
        i++;
        SkipWhitespace(ref i, text, sw, timeoutTicks, ref timedOut);
        if (timedOut || i > text.Length) return false;
        if (i < text.Length && text[i] == ']')
        {
            i++;
            return true;
        }

        while (i < text.Length)
        {
            if (!ParseValue(ref i, text, sw, timeoutTicks, depth, ref timedOut)) return false;
            SkipWhitespace(ref i, text, sw, timeoutTicks, ref timedOut);
            if (timedOut || i >= text.Length) return false;
            if (text[i] == ']')
            {
                i++;
                return true;
            }
            if (text[i] != ',') return false;
            i++;
            SkipWhitespace(ref i, text, sw, timeoutTicks, ref timedOut);
            if (timedOut) return false;
        }

        return false;
    }

    private static bool ParseString(ref int i, string text, System.Diagnostics.Stopwatch? sw, long timeoutTicks, ref bool timedOut)
    {
        if (i >= text.Length || text[i] != '"') return false;
        i++;
        while (i < text.Length)
        {
            if ((i & 0x3FF) == 0 && TimeoutHelpers.IsExpired(sw, timeoutTicks))
            {
                timedOut = true;
                return false;
            }

            char c = text[i++];
            if (c == '"') return true;
            if (c == '\\')
            {
                if (i >= text.Length) return false;
                char esc = text[i++];
                if (esc == 'u')
                {
                    for (int j = 0; j < 4; j++)
                    {
                        if (i >= text.Length || !IsHex(text[i++])) return false;
                    }
                }
                else if (esc != '"' && esc != '\\' && esc != '/' && esc != 'b' && esc != 'f' && esc != 'n' && esc != 'r' && esc != 't')
                {
                    return false;
                }
                continue;
            }

            if (c < 0x20) return false;
        }

        return false;
    }

    private static bool ParseNumber(ref int i, string text)
    {
        int start = i;
        if (text[i] == '-') i++;
        if (i >= text.Length) return false;

        if (text[i] == '0')
        {
            i++;
            if (i < text.Length && IsDigit(text[i])) return false;
        }
        else
        {
            if (!IsDigit(text[i])) return false;
            while (i < text.Length && IsDigit(text[i])) i++;
        }

        if (i < text.Length && text[i] == '.')
        {
            i++;
            if (i >= text.Length || !IsDigit(text[i])) return false;
            while (i < text.Length && IsDigit(text[i])) i++;
        }

        if (i < text.Length && (text[i] == 'e' || text[i] == 'E'))
        {
            i++;
            if (i < text.Length && (text[i] == '+' || text[i] == '-')) i++;
            if (i >= text.Length || !IsDigit(text[i])) return false;
            while (i < text.Length && IsDigit(text[i])) i++;
        }

        return i > start;
    }

    private static bool IsDigit(char value) => value is >= '0' and <= '9';

    private static bool ConsumeLiteral(ref int i, string text, string literal)
    {
        if (i + literal.Length > text.Length) return false;
        for (int j = 0; j < literal.Length; j++)
        {
            if (text[i + j] != literal[j]) return false;
        }

        i += literal.Length;
        return true;
    }

    private static bool IsHex(char c)
    {
        return (c >= '0' && c <= '9') ||
               (c >= 'a' && c <= 'f') ||
               (c >= 'A' && c <= 'F');
    }
}
