namespace FileInspectorX;

internal static partial class Signatures
{
    // Identify the binary container only. License authenticity and entitlement belong to the product.
    internal static bool TryMatchOfflineLicense(ReadOnlySpan<byte> sample, long? length, Stream? stream,
        out ContentTypeDetectionResult? result)
    {
        result = null;
        if (sample.Length < 11 || length is null or < 16 or > 1_048_576 || sample[6] != 0) return false;
        string? extension = sample.Slice(0, 6).SequenceEqual("TXLIC1"u8) ? "txlic"
            : sample.Slice(0, 6).SequenceEqual("GXLIC1"u8) ? "gxlic" : null;
        if (extension == null || ReadUInt32LittleEndian(sample, 7) != length.Value - 15) return false;
        if (sample.Length != length.Value)
        {
            if (length.Value > OperationSettings.DetectionReadBudgetBytes || stream == null || !stream.CanSeek || !TryReadAt(stream, 0, (int)length.Value, out var complete)) return false;
            sample = complete;
        }
        var token = sample.Slice(11, sample.Length - 15);
        if (ComputeCrc32(token) != ReadUInt32LittleEndian(sample, sample.Length - 4)) return false;
        int separators = 0, segmentLength = 0;
        foreach (byte value in token)
        {
            if (value == '.')
            {
                if (segmentLength == 0 || ++separators > 2) return false;
                segmentLength = 0;
                continue;
            }
            if ((char)value is not (>= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '-' or '_')) return false;
            segmentLength++;
        }
        if (separators != 2 || segmentLength == 0) return false;
        result = new ContentTypeDetectionResult
        {
            Extension = extension, MimeType = "application/octet-stream",
            Confidence = "High", Reason = "offline-license:header+length+compact-jws+crc32"
        };
        return true;
    }
}
