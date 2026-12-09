namespace FileInspectorX;

internal static partial class Signatures
{
    internal const string WindowsThumbnailCacheMime = "application/vnd.microsoft.windows.thumbnail-cache";

    private static bool TryMatchWindowsThumbnailCache(ReadOnlySpan<byte> src, long? completeLength, out ContentTypeDetectionResult? result)
    {
        result = null;
        if (src.Length < 24) return false;
        if (!src.Slice(0, 4).SequenceEqual("CMMM"u8))
            return TryMatchWindowsThumbnailIndex(src, completeLength, out result);

        uint version = ReadUInt32LittleEndian(src, 4);
        int maxCacheType = version switch { 20 or 21 => 4, 26 or 28 or 30 => 8, 31 => 10, 32 => 13, _ => -1 };
        int headerSize = version == 28 ? 28 : 24;
        if (maxCacheType < 0 || src.Length < headerSize || ReadUInt32LittleEndian(src, 8) > (uint)maxCacheType) return false;

        // Windows 8 v2 introduced a reserved word before the two offsets.
        int offsetField = version <= 26 ? 12 : 16;
        uint firstEntry = ReadUInt32LittleEndian(src, offsetField);
        uint available = ReadUInt32LittleEndian(src, offsetField + 4);
        if ((firstEntry != 0 && firstEntry < headerSize) || (available != 0 && (available < headerSize || available < firstEntry)) ||
            (completeLength.HasValue && (firstEntry > completeLength.Value || available > completeLength.Value))) return false;
        if (firstEntry != 0 && available > firstEntry && firstEntry <= src.Length - 4 &&
            !src.Slice((int)firstEntry, 4).SequenceEqual("CMMM"u8)) return false;

        result = BinaryResult("thumbcache", WindowsThumbnailCacheMime, "thumbcache:cmmm-header;entries-not-validated");
        result.Confidence = "Medium";
        return true;
    }

    private static bool TryMatchWindowsThumbnailIndex(ReadOnlySpan<byte> src, long? completeLength, out ContentTypeDetectionResult? result)
    {
        result = null;
        int usedField;
        if (src.Slice(0, 4).SequenceEqual("IMMM"u8) && ReadUInt32LittleEndian(src, 4) is 20 or 21)
            usedField = 12;
        else if (src.Length >= 28 && src.Slice(4, 4).SequenceEqual("IMMM"u8) && ReadUInt32LittleEndian(src, 8) is 30 or 31 or 32)
            usedField = 20;
        else
            return false;

        uint used = ReadUInt32LittleEndian(src, usedField);
        uint entries = ReadUInt32LittleEndian(src, usedField + 4);
        // Every index entry has at least an eight-byte cache identifier.
        int headerSize = usedField == 12 ? 24 : 28;
        if (used > entries || (completeLength.HasValue && headerSize + 8L * entries > completeLength.Value)) return false;

        result = BinaryResult("thumbcache", WindowsThumbnailCacheMime, "thumbcache:immm-index-header;entries-not-validated");
        result.Confidence = "Medium";
        return true;
    }

    private static bool TryMatchAppleDouble(ReadOnlySpan<byte> src, long? completeLength, out ContentTypeDetectionResult? result)
    {
        result = null;
        const int headerSize = 26;
        const int descriptorSize = 12;
        if (src.Length < headerSize || ReadUInt32BigEndian(src, 0) != 0x00051607 ||
            ReadUInt32BigEndian(src, 4) != 0x00020000) return false;

        int count = (src[24] << 8) | src[25];
        int tableEnd = headerSize + count * descriptorSize;
        if (count == 0 || tableEnd > src.Length) return false;
        for (int cursor = headerSize; cursor < tableEnd; cursor += descriptorSize)
        {
            uint id = ReadUInt32BigEndian(src, cursor);
            uint offset = ReadUInt32BigEndian(src, cursor + 4);
            uint size = ReadUInt32BigEndian(src, cursor + 8);
            if (id is 0 or 1 || offset < tableEnd ||
                (completeLength.HasValue && (ulong)offset + size > (ulong)completeLength.Value)) return false;
        }

        result = BinaryResult("appledouble", "application/applefile", "appledouble:v2;entry-table;entry-data-not-validated");
        result.Confidence = "Medium";
        return true;
    }

    private static bool TryMatchDsStore(ReadOnlySpan<byte> src, long? completeLength, out ContentTypeDetectionResult? result)
    {
        result = null;
        if (src.Length < 36 || ReadUInt32BigEndian(src, 0) != 1 || !src.Slice(4, 4).SequenceEqual("Bud1"u8)) return false;

        uint offset = ReadUInt32BigEndian(src, 8);
        uint size = ReadUInt32BigEndian(src, 12);
        // The allocator records offsets relative to the four-byte alignment header.
        if (offset < 32 || size < 32 || offset != ReadUInt32BigEndian(src, 16) ||
            (completeLength.HasValue && (ulong)offset + 4 + size > (ulong)completeLength.Value)) return false;

        result = BinaryResult("ds_store", "application/x-apple-ds-store", "ds_store:buddy-allocator-header;blocks-not-validated");
        result.Confidence = "Medium";
        return true;
    }
}
