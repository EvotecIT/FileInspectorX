namespace FileInspectorX;

/// <summary>
/// Detectors that validate both ends of a file or structures at fixed offsets.
/// </summary>
internal static partial class Signatures
{
    private const long QoiPixelStreamScanBudget = 1L << 20;
    internal static bool TryMatchCompleteContainers(ReadOnlySpan<byte> src, out ContentTypeDetectionResult? result)
    {
        if (TryMatchParquet(src, out result)) return true;
        if (TryMatchArrow(src, out result)) return true;
        if (TryMatchDeb(src, out result)) return true;
        if (TryMatchVhdx(src, out result)) return true;
        if (TryMatchVhd(src, out result)) return true;
        if (TryMatchQoi(src, out result) && result?.Confidence == "High") return true;
        result = null;
        return false;
    }

    internal static bool TryMatchSeekableContainers(Stream stream, out ContentTypeDetectionResult? result)
    {
        result = null;
        if (!stream.CanRead || !stream.CanSeek) return false;
        long originalPosition = stream.Position;
        try
        {
            if (TryMatchParquet(stream, out result)) return true;
            if (TryMatchArrow(stream, out result)) return true;
            if (TryMatchDeb(stream, out result)) return true;
            if (TryMatchVhdx(stream, out result)) return true;
            if (TryMatchVhd(stream, out result)) return true;
            if (TryMatchQoi(stream, out result)) return true;
            return false;
        }
        catch
        {
            result = null;
            return false;
        }
        finally
        {
            try { stream.Seek(originalPosition, SeekOrigin.Begin); } catch { }
        }
    }

    internal static bool TryMatchParquet(ReadOnlySpan<byte> src, out ContentTypeDetectionResult? result)
    {
        result = null;
        if (src.Length < 13) return false;
        bool encrypted = src.Slice(0, 4).SequenceEqual("PARE"u8);
        if (!encrypted && !src.Slice(0, 4).SequenceEqual("PAR1"u8)) return false;
        if (!src.Slice(src.Length - 4, 4).SequenceEqual(encrypted ? "PARE"u8 : "PAR1"u8)) return false;
        uint footerLength = ReadUInt32LittleEndian(src, src.Length - 8);
        if (footerLength == 0 || footerLength > src.Length - 12) return false;
        int footerStart = src.Length - 8 - (int)footerLength;
        bool encryptedColumns = false;
        if (!encrypted && !TryValidateParquetMetadata(src.Slice(footerStart, (int)footerLength), footerStart,
                out encryptedColumns)) return false;
        result = BinaryResult("parquet", "application/vnd.apache.parquet", encrypted ? "parquet:encrypted-footer" : "parquet:footer");
        if (encrypted || encryptedColumns) result.Confidence = "Medium";
        return true;
    }

    internal static bool TryMatchArrow(ReadOnlySpan<byte> src, out ContentTypeDetectionResult? result)
    {
        result = null;
        if (src.Length < 26 || !src.Slice(0, 6).SequenceEqual("ARROW1"u8) || src[6] != 0 || src[7] != 0 ||
            !src.Slice(src.Length - 6, 6).SequenceEqual("ARROW1"u8)) return false;
        uint footerLength = ReadUInt32LittleEndian(src, src.Length - 10);
        if (footerLength < 8 || footerLength > src.Length - 18) return false;
        int footerStart = checked(src.Length - 10 - (int)footerLength);
        uint rootOffset = ReadUInt32LittleEndian(src, footerStart);
        if (footerStart < 8 || rootOffset < 4 || (ulong)rootOffset + 4 > footerLength ||
            !TryValidateArrowFooter(src.Slice(footerStart, (int)footerLength), footerStart)) return false;
        result = BinaryResult("arrow", "application/vnd.apache.arrow.file", "arrow-ipc:file-footer");
        result.Confidence = "Medium";
        result.Reason += ";field-semantics-not-validated";
        return true;
    }

    internal static bool TryMatchDeb(ReadOnlySpan<byte> src, out ContentTypeDetectionResult? result)
    {
        result = null;
        if (src.Length < 72 || !src.Slice(0, 8).SequenceEqual("!<arch>\n"u8)) return false;
        int cursor = 8;
        bool version = false;
        bool control = false;
        bool data = false;
        bool controlTarValidated = false;
        bool dataTarValidated = false;
        int member = 0;
        while (cursor + 60 <= src.Length && member < 4096)
        {
            ReadOnlySpan<byte> header = src.Slice(cursor, 60);
            if (header[58] != (byte)'`' || header[59] != (byte)'\n' || !TryParseArSize(header.Slice(48, 10), out long size)) return false;
            string name = ParseArName(header.Slice(0, 16));
            long dataOffset = cursor + 60L;
            long next = dataOffset + size + (size & 1);
            if (size < 0 || next > src.Length) return false;
            if ((size & 1) != 0 && src[(int)(dataOffset + size)] != (byte)'\n') return false;
            if (member == 0)
            {
                if (name != "debian-binary" || size != 4 || !src.Slice((int)dataOffset, 4).SequenceEqual("2.0\n"u8)) return false;
                version = true;
            }
            else if (member == 1)
            {
                if (!name.StartsWith("control.tar", StringComparison.Ordinal) || size <= 0 ||
                    !TryValidateDebTarMember(name, src.Slice((int)dataOffset, (int)size), out controlTarValidated)) return false;
                control = true;
            }
            else if (member == 2)
            {
                if (!name.StartsWith("data.tar", StringComparison.Ordinal) || size <= 0 ||
                    !TryValidateDebTarMember(name, src.Slice((int)dataOffset, (int)size), out dataTarValidated)) return false;
                data = true;
            }
            cursor = (int)next;
            member++;
        }
        if (!version || !control || !data || cursor != src.Length) return false;
        result = BinaryResult("deb", "application/vnd.debian.binary-package", "deb:ar-members");
        if (!controlTarValidated || !dataTarValidated)
        {
            result.Confidence = "Medium";
            result.Reason += ";member-payloads-partially-validated";
        }
        return true;
    }

    internal static bool TryMatchVhdx(ReadOnlySpan<byte> src, out ContentTypeDetectionResult? result)
    {
        result = null;
        if (src.Length < 1024 * 1024 || !src.Slice(0, 8).SequenceEqual("vhdxfile"u8)) return false;
        bool header = TryValidateVhdxHeader(src.Slice(64 * 1024, 4096)) || TryValidateVhdxHeader(src.Slice(128 * 1024, 4096));
        bool region = TryFindVhdxRegions(src, out VhdxRegions regions);
        if (!header || !region) return false;
        bool metadataValidated = TryValidateVhdxMetadata(src, regions);
        result = BinaryResult("vhdx", "application/x-vhdx", "vhdx:file+header+region");
        result.Confidence = "Medium";
        result.Reason += metadataValidated ? ";bat-entries-not-validated" : ";metadata-not-validated";
        return true;
    }

    internal static bool TryMatchVhd(ReadOnlySpan<byte> src, out ContentTypeDetectionResult? result)
    {
        result = null;
        if (src.Length < 512) return false;
        return TryMatchVhdContainer(src, src.Slice(src.Length - 512, 512), out result);
    }

    private static bool TryMatchParquet(Stream stream, out ContentTypeDetectionResult? result)
    {
        result = null;
        if (stream.Length < 13 || !TryReadAt(stream, 0, 4, out var start) || !TryReadAt(stream, stream.Length - 8, 8, out var tail)) return false;
        bool encrypted = new ReadOnlySpan<byte>(start).SequenceEqual("PARE"u8);
        if (!encrypted && !new ReadOnlySpan<byte>(start).SequenceEqual("PAR1"u8)) return false;
        var tailSpan = new ReadOnlySpan<byte>(tail);
        if (!tailSpan.Slice(4, 4).SequenceEqual(encrypted ? "PARE"u8 : "PAR1"u8)) return false;
        uint footerLength = ReadUInt32LittleEndian(tailSpan, 0);
        if (footerLength == 0 || footerLength > stream.Length - 12) return false;
        if (!encrypted)
        {
            if (footerLength > Math.Max(256, OperationSettings.DetectionReadBudgetBytes))
            {
                result = BinaryResult("parquet", "application/vnd.apache.parquet", "parquet:framed;footer-budget");
                result.Confidence = "Medium";
                return true;
            }
            long footerStart = stream.Length - 8 - footerLength;
            if (!TryReadAt(stream, footerStart, (int)footerLength, out var footer) ||
                !TryValidateParquetMetadata(new ReadOnlySpan<byte>(footer), footerStart, out bool encryptedColumns)) return false;
            if (encryptedColumns)
            {
                result = BinaryResult("parquet", "application/vnd.apache.parquet", "parquet:footer;encrypted-columns");
                result.Confidence = "Medium";
                return true;
            }
        }
        result = BinaryResult("parquet", "application/vnd.apache.parquet", encrypted ? "parquet:encrypted-footer" : "parquet:footer");
        if (encrypted) result.Confidence = "Medium";
        return true;
    }

    private static bool TryMatchArrow(Stream stream, out ContentTypeDetectionResult? result)
    {
        result = null;
        if (stream.Length < 26 || !TryReadAt(stream, 0, 8, out var start) || !TryReadAt(stream, stream.Length - 10, 10, out var tail)) return false;
        var tailSpan = new ReadOnlySpan<byte>(tail);
        var startSpan = new ReadOnlySpan<byte>(start);
        if (!startSpan.Slice(0, 6).SequenceEqual("ARROW1"u8) || startSpan[6] != 0 || startSpan[7] != 0 ||
            !tailSpan.Slice(4, 6).SequenceEqual("ARROW1"u8)) return false;
        uint footerLength = ReadUInt32LittleEndian(tailSpan, 0);
        if (footerLength < 8 || footerLength > stream.Length - 18) return false;
        long footerStart = stream.Length - 10 - footerLength;
        if (footerStart < 8) return false;
        if (footerLength > Math.Max(256, OperationSettings.DetectionReadBudgetBytes))
        {
            result = BinaryResult("arrow", "application/vnd.apache.arrow.file", "arrow-ipc:framed;footer-budget");
            result.Confidence = "Medium";
            return true;
        }
        if (!TryReadAt(stream, footerStart, (int)footerLength, out var footerBytes) ||
            !TryValidateArrowFooter(new ReadOnlySpan<byte>(footerBytes), footerStart)) return false;
        result = BinaryResult("arrow", "application/vnd.apache.arrow.file", "arrow-ipc:file-footer");
        result.Confidence = "Medium";
        result.Reason += ";field-semantics-not-validated";
        return true;
    }

    private static bool TryMatchDeb(Stream stream, out ContentTypeDetectionResult? result)
    {
        result = null;
        if (stream.Length < 72 || !TryReadAt(stream, 0, 8, out var signature) || !new ReadOnlySpan<byte>(signature).SequenceEqual("!<arch>\n"u8)) return false;
        long cursor = 8;
        bool version = false;
        bool control = false;
        bool data = false;
        bool controlTarValidated = false;
        bool dataTarValidated = false;
        for (int member = 0; member < 4096 && cursor + 60 <= stream.Length; member++)
        {
            if (!TryReadAt(stream, cursor, 60, out var headerBytes)) return false;
            var header = new ReadOnlySpan<byte>(headerBytes);
            if (header[58] != (byte)'`' || header[59] != (byte)'\n' || !TryParseArSize(header.Slice(48, 10), out long size)) return false;
            string name = ParseArName(header.Slice(0, 16));
            long dataOffset = cursor + 60;
            long next = dataOffset + size + (size & 1);
            if (size < 0 || next > stream.Length) return false;
            if ((size & 1) != 0 && (!TryReadAt(stream, dataOffset + size, 1, out var padding) ||
                padding[0] != (byte)'\n')) return false;
            if (member == 0)
            {
                if (name != "debian-binary" || size != 4 || !TryReadAt(stream, dataOffset, 4, out var value) || !new ReadOnlySpan<byte>(value).SequenceEqual("2.0\n"u8)) return false;
                version = true;
            }
            else if (member == 1)
            {
                if (!name.StartsWith("control.tar", StringComparison.Ordinal) || size <= 0 ||
                    !TryValidateDebTarMember(stream, name, dataOffset, size, out controlTarValidated)) return false;
                control = true;
            }
            else if (member == 2)
            {
                if (!name.StartsWith("data.tar", StringComparison.Ordinal) || size <= 0 ||
                    !TryValidateDebTarMember(stream, name, dataOffset, size, out dataTarValidated)) return false;
                data = true;
            }
            cursor = next;
        }
        if (!version || !control || !data || cursor != stream.Length) return false;
        result = BinaryResult("deb", "application/vnd.debian.binary-package", "deb:ar-members");
        if (!controlTarValidated || !dataTarValidated)
        {
            result.Confidence = "Medium";
            result.Reason += ";member-payloads-partially-validated";
        }
        return true;
    }

    private static bool TryValidateDebTarMember(Stream stream, string name, long offset, long length, out bool tarValidated)
    {
        tarValidated = false;
        if (name is "control.tar" or "data.tar")
            return TryValidateCompleteTarArchive(stream, offset, length,
                name == "control.tar" ? "control" : null, out tarValidated);
        int prefixLength = (int)Math.Min(length, 512);
        return prefixLength > 0 && TryReadAt(stream, offset, prefixLength, out var prefix) &&
               TryValidateDebTarMember(name, new ReadOnlySpan<byte>(prefix), out tarValidated, length);
    }

    private static bool TryValidateDebTarMember(string name, ReadOnlySpan<byte> payload, out bool tarValidated, long? completeLength = null)
    {
        tarValidated = false;
        long length = completeLength ?? payload.Length;
        if (name is "control.tar" or "data.tar")
            return length == payload.Length && TryValidateCompleteTarArchive(payload,
                name == "control.tar" ? "control" : null, out tarValidated);
        if (name.EndsWith(".tar.gz", StringComparison.Ordinal)) return length >= 10 && payload.Length >= 10 && TryMatchGzip(payload, out _);
        if (name.EndsWith(".tar.bz2", StringComparison.Ordinal)) return length >= 10 && payload.Length >= 10 && TryMatchBzip2(payload, out _);
        if (name.EndsWith(".tar.xz", StringComparison.Ordinal))
            return length >= 6 && payload.Length >= 6 && payload.Slice(0, 6).SequenceEqual(new byte[] { 0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00 });
        if (name.EndsWith(".tar.zst", StringComparison.Ordinal))
            return length >= 4 && payload.Length >= 4 && ReadUInt32LittleEndian(payload, 0) == 0xFD2FB528;
        if (name.EndsWith(".tar.lzma", StringComparison.Ordinal))
            return length >= 14 && payload.Length >= 14 && TryValidateLzmaAloneHeader(payload);
        return false;
    }

    private static bool TryValidateLzmaAloneHeader(ReadOnlySpan<byte> payload)
    {
        // LZMA-Alone: properties, little-endian dictionary size, uncompressed size, then range-coded data.
        if (payload.Length < 14 || payload[0] > 224 || payload[13] != 0) return false;
        uint dictionarySize = ReadUInt32LittleEndian(payload, 1);
        if (dictionarySize < 4096) return false;
        uint highestBit = 1;
        while (highestBit <= dictionarySize / 2) highestBit <<= 1;
        return dictionarySize == highestBit || dictionarySize - highestBit == highestBit / 2;
    }

    private static bool TryValidateCompleteTarArchive(ReadOnlySpan<byte> archive, string? requiredMember, out bool complete,
        bool allowV7 = false)
    {
        complete = false;
        if (archive.Length < 1536 || (archive.Length & 511) != 0) return false;
        long cursor = 0;
        bool sawHeader = false;
        bool sawRequiredMember = requiredMember == null;
        int remainingBudget = Math.Max(1536, OperationSettings.DetectionReadBudgetBytes);
        while (cursor <= archive.Length - 512)
        {
            if (remainingBudget < 512) return sawHeader && sawRequiredMember;
            remainingBudget -= 512;
            var header = archive.Slice((int)cursor, 512);
            if (!TryReadTarHeader(header, out ulong dataLength, out ulong paddedDataLength, out bool zeroBlock, allowV7)) return false;
            if (zeroBlock)
            {
                if (!sawHeader || !sawRequiredMember || cursor > archive.Length - 1024) return false;
                if (remainingBudget < 512) return allowV7;
                if (!IsAllZero(archive.Slice((int)cursor + 512, 512))) return false;
                remainingBudget -= 512;
                int tailLength = archive.Length - (int)cursor - 1024;
                int inspectedTail = Math.Min(tailLength, remainingBudget);
                if (!IsAllZero(archive.Slice((int)cursor + 1024, inspectedTail))) return false;
                complete = inspectedTail == tailLength;
                return true;
            }
            sawHeader = true;
            sawRequiredMember |= TarHeaderNameMatches(header, requiredMember);
            if (paddedDataLength > (ulong)(archive.Length - cursor - 512)) return false;
            int paddingLength = checked((int)(paddedDataLength - dataLength));
            if (paddingLength > 0)
            {
                if (remainingBudget < paddingLength) return sawHeader && sawRequiredMember;
                remainingBudget -= paddingLength;
                int paddingOffset = checked((int)(cursor + 512 + (long)dataLength));
                if (!IsAllZero(archive.Slice(paddingOffset, paddingLength))) return false;
            }
            cursor += 512 + (long)paddedDataLength;
        }
        return false;
    }

    private static bool TryValidateCompleteTarArchive(Stream stream, long offset, long length,
        string? requiredMember, out bool complete, bool allowV7 = false)
    {
        complete = false;
        if (offset < 0 || length < 1536 || (length & 511) != 0 || offset > stream.Length - length) return false;
        long cursor = 0;
        bool sawHeader = false;
        bool sawRequiredMember = requiredMember == null;
        int remainingBudget = Math.Max(1536, OperationSettings.DetectionReadBudgetBytes);
        while (cursor <= length - 512)
        {
            if (remainingBudget < 512) return sawHeader && sawRequiredMember;
            remainingBudget -= 512;
            if (!TryReadAt(stream, offset + cursor, 512, out var headerBytes)) return false;
            var header = new ReadOnlySpan<byte>(headerBytes);
            if (!TryReadTarHeader(header, out ulong dataLength, out ulong paddedDataLength, out bool zeroBlock, allowV7)) return false;
            if (zeroBlock)
            {
                if (!sawHeader || !sawRequiredMember || cursor > length - 1024) return false;
                if (remainingBudget < 512) return allowV7;
                if (!TryReadAt(stream, offset + cursor + 512, 512, out var secondZero) ||
                    !IsAllZero(new ReadOnlySpan<byte>(secondZero))) return false;
                remainingBudget -= 512;
                if (!TryValidateZeroRange(stream, offset + cursor + 1024, length - cursor - 1024,
                        remainingBudget, out complete)) return false;
                return true;
            }
            sawHeader = true;
            sawRequiredMember |= TarHeaderNameMatches(header, requiredMember);
            if (paddedDataLength > (ulong)(length - cursor - 512)) return false;
            int paddingLength = checked((int)(paddedDataLength - dataLength));
            if (paddingLength > 0)
            {
                if (remainingBudget < paddingLength) return sawHeader && sawRequiredMember;
                remainingBudget -= paddingLength;
                if (!TryReadAt(stream, offset + cursor + 512 + (long)dataLength, paddingLength, out var padding) ||
                    !IsAllZero(new ReadOnlySpan<byte>(padding))) return false;
            }
            cursor += 512 + (long)paddedDataLength;
        }
        return false;
    }

    private static bool TarHeaderNameMatches(ReadOnlySpan<byte> header, string? requiredMember)
    {
        if (requiredMember == null) return true;
        int length = 0;
        while (length < 100 && header[length] != 0) length++;
        ReadOnlySpan<byte> name = header.Slice(0, length);
        if (name.Length >= 2 && name[0] == (byte)'.' && name[1] == (byte)'/') name = name.Slice(2);
        if (name.Length == requiredMember.Length + 1 && name[name.Length - 1] == (byte)'/')
            name = name.Slice(0, name.Length - 1);
        if (name.Length != requiredMember.Length) return false;
        for (int index = 0; index < name.Length; index++)
            if (name[index] != (byte)requiredMember[index]) return false;
        return true;
    }

    private static bool TryValidateZeroRange(Stream stream, long offset, long length, int budget, out bool complete)
    {
        complete = false;
        if (offset < 0 || length < 0 || offset > stream.Length - length) return false;
        var buffer = new byte[4096];
        long cursor = 0;
        long inspectionLength = Math.Min(length, Math.Max(0, budget));
        while (cursor < inspectionLength)
        {
            int wanted = (int)Math.Min(buffer.Length, inspectionLength - cursor);
            if (!TryReadAt(stream, offset + cursor, wanted, out var bytes) || !IsAllZero(new ReadOnlySpan<byte>(bytes))) return false;
            cursor += wanted;
        }
        complete = cursor == length;
        return true;
    }

    private static bool TryReadTarHeader(ReadOnlySpan<byte> header, out ulong dataLength,
        out ulong paddedDataLength, out bool zeroBlock, bool allowV7)
    {
        dataLength = 0;
        paddedDataLength = 0;
        zeroBlock = IsAllZero(header);
        if (zeroBlock) return true;
        if (header.Length != 512 || (!header.Slice(257, 5).SequenceEqual("ustar"u8) &&
            (!allowV7 || !LooksLikeV7TarHeader(header))) ||
            !TryReadTarOctal(header.Slice(124, 12), out dataLength) ||
            !TryReadTarOctal(header.Slice(148, 8), out ulong storedChecksum)) return false;
        ulong checksum = 0;
        for (int index = 0; index < header.Length; index++)
            checksum += index is >= 148 and < 156 ? 0x20u : header[index];
        if (checksum != storedChecksum || dataLength > ulong.MaxValue - 511) return false;
        paddedDataLength = (dataLength + 511) & ~511UL;
        return true;
    }

    private static bool LooksLikeV7TarHeader(ReadOnlySpan<byte> header)
        => header.Length >= 512 && header[0] != 0 && IsAllZero(header.Slice(257, 255)) &&
           TryReadTarOctal(header.Slice(100, 8), out _) && TryReadTarOctal(header.Slice(108, 8), out _) &&
           TryReadTarOctal(header.Slice(116, 8), out _) && TryReadTarOctal(header.Slice(136, 12), out _);

    private static bool TryReadTarOctal(ReadOnlySpan<byte> field, out ulong value)
    {
        value = 0;
        bool sawDigit = false;
        bool terminated = false;
        foreach (byte current in field)
        {
            if (current is 0 or 0x20)
            {
                terminated |= sawDigit;
                continue;
            }
            if (terminated || current is < (byte)'0' or > (byte)'7' || value > (ulong.MaxValue - 7) / 8)
                return false;
            sawDigit = true;
            value = value * 8 + (uint)(current - (byte)'0');
        }
        return sawDigit;
    }

    private static bool IsAllZero(ReadOnlySpan<byte> value)
    {
        foreach (byte current in value)
            if (current != 0) return false;
        return true;
    }

    private static bool TryMatchVhdx(Stream stream, out ContentTypeDetectionResult? result)
    {
        result = null;
        if (stream.Length < 1024 * 1024 || !TryReadAt(stream, 0, 8, out var signature) || !new ReadOnlySpan<byte>(signature).SequenceEqual("vhdxfile"u8)) return false;
        bool header = TryReadAt(stream, 64 * 1024, 4096, out var header1) && TryValidateVhdxHeader(new ReadOnlySpan<byte>(header1)) ||
                      TryReadAt(stream, 128 * 1024, 4096, out var header2) && TryValidateVhdxHeader(new ReadOnlySpan<byte>(header2));
        VhdxRegions regions = default;
        bool region = TryReadAt(stream, 192 * 1024, 64 * 1024, out var region1) &&
                          TryValidateVhdxRegionTable(new ReadOnlySpan<byte>(region1), stream.Length, out regions) ||
                      TryReadAt(stream, 256 * 1024, 64 * 1024, out var region2) &&
                          TryValidateVhdxRegionTable(new ReadOnlySpan<byte>(region2), stream.Length, out regions);
        if (!header || !region) return false;
        bool metadataValidated = regions.MetadataLength <= Math.Max(1024 * 1024, OperationSettings.DetectionReadBudgetBytes) &&
                                 TryReadAt(stream, checked((long)regions.MetadataOffset), checked((int)regions.MetadataLength), out var metadata) &&
                                 TryValidateVhdxMetadata(new ReadOnlySpan<byte>(metadata), regions.BatLength);
        result = BinaryResult("vhdx", "application/x-vhdx", "vhdx:file+header+region");
        result.Confidence = "Medium";
        result.Reason += metadataValidated ? ";bat-entries-not-validated" : ";metadata-not-validated";
        return true;
    }

    private static bool TryMatchVhd(Stream stream, out ContentTypeDetectionResult? result)
    {
        result = null;
        if (stream.Length < 512 || !TryReadAt(stream, stream.Length - 512, 512, out var footer)) return false;
        return TryMatchVhdContainer(stream, new ReadOnlySpan<byte>(footer), out result);
    }

    private static bool TryMatchQoi(Stream stream, out ContentTypeDetectionResult? result)
    {
        result = null;
        if (stream.Length < 23 || !TryReadAt(stream, 0, 14, out var header) || !TryReadAt(stream, stream.Length - 8, 8, out var end)) return false;
        if (!TryMatchQoi(new ReadOnlySpan<byte>(header), out var headerResult) ||
            !new ReadOnlySpan<byte>(end).SequenceEqual(new byte[] { 0, 0, 0, 0, 0, 0, 0, 1 })) return false;
        var headerSpan = new ReadOnlySpan<byte>(header);
        ulong expectedPixels = (ulong)ReadUInt32BigEndian(headerSpan, 4) * ReadUInt32BigEndian(headerSpan, 8);
        long dataEnd = stream.Length - 8;
        if (dataEnd - 14 > QoiPixelStreamScanBudget)
        {
            result = headerResult;
            result!.Reason = "qoi:header+end-marker;pixel-scan-budget";
            return true;
        }
        long cursor = 14;
        ulong pixels = 0;
        stream.Seek(cursor, SeekOrigin.Begin);
        while (cursor < dataEnd && pixels < expectedPixels)
        {
            int current = stream.ReadByte();
            if (current < 0) return false;
            cursor++;
            byte operation = (byte)current;
            int payloadLength = operation == 0xFE ? 3 : operation == 0xFF ? 4 : (operation & 0xC0) == 0x80 ? 1 : 0;
            ulong produced = (operation & 0xC0) == 0xC0 && operation < 0xFE ? (ulong)(operation & 0x3F) + 1 : 1;
            if (cursor + payloadLength > dataEnd || produced > expectedPixels - pixels) return false;
            for (int index = 0; index < payloadLength; index++)
                if (stream.ReadByte() < 0) return false;
            cursor += payloadLength;
            pixels += produced;
        }
        if (pixels != expectedPixels || cursor != dataEnd) return false;
        result = headerResult;
        result!.Confidence = "High";
        result.Reason = "qoi:header+pixel-stream+end-marker";
        return true;
    }

    private static bool TryMatchVhdContainer(ReadOnlySpan<byte> file, ReadOnlySpan<byte> footer, out ContentTypeDetectionResult? result)
    {
        result = null;
        if (!TryValidateVhdFooter(footer, out uint diskType, out ulong dataOffset, out ulong currentSize)) return false;
        if (diskType == 2)
        {
            if (dataOffset != ulong.MaxValue || currentSize > int.MaxValue || currentSize + 512UL != (ulong)file.Length) return false;
        }
        else
        {
            if (dataOffset > int.MaxValue || dataOffset + 1024UL > (ulong)file.Length ||
                !TryValidateVhdDynamicHeader(file.Slice((int)dataOffset, 1024), file.Length, diskType, currentSize, out VhdBatInfo bat) ||
                bat.TableOffset > int.MaxValue || bat.TableLength > int.MaxValue ||
                !TryValidateVhdBat(file.Slice((int)bat.TableOffset, (int)bat.TableLength), file.Length, bat)) return false;
        }
        result = BinaryResult("vhd", "application/x-vhd", $"vhd:footer;type={diskType}");
        if (diskType == 4)
        {
            result.Confidence = "Medium";
            result.Reason += ";parent-locators-not-validated";
        }
        if (diskType is 3 or 4 && (file.Length < 512 || !file.Slice(0, 512).SequenceEqual(footer)))
        {
            result.Confidence = "Medium";
            result.Reason += ";leading-footer-not-validated";
        }
        return true;
    }

    private static bool TryMatchVhdContainer(Stream stream, ReadOnlySpan<byte> footer, out ContentTypeDetectionResult? result)
    {
        result = null;
        if (!TryValidateVhdFooter(footer, out uint diskType, out ulong dataOffset, out ulong currentSize)) return false;
        StructuredValidationStatus batStatus = StructuredValidationStatus.Complete;
        if (diskType == 2)
        {
            if (dataOffset != ulong.MaxValue || currentSize > long.MaxValue || currentSize + 512UL != (ulong)stream.Length) return false;
        }
        else
        {
            if (dataOffset > long.MaxValue || dataOffset + 1024UL > (ulong)stream.Length ||
                !TryReadAt(stream, (long)dataOffset, 1024, out var dynamicHeader) ||
                !TryValidateVhdDynamicHeader(new ReadOnlySpan<byte>(dynamicHeader), stream.Length, diskType, currentSize, out VhdBatInfo bat) ||
                bat.TableOffset > long.MaxValue) return false;
            batStatus = TryValidateVhdBat(stream, bat);
            if (batStatus == StructuredValidationStatus.Invalid) return false;
        }
        result = BinaryResult("vhd", "application/x-vhd", $"vhd:footer;type={diskType}");
        if (batStatus == StructuredValidationStatus.Sampled)
        {
            result.Confidence = "Medium";
            result.Reason += ";bat-scan-budget";
        }
        if (diskType == 4)
        {
            result.Confidence = "Medium";
            result.Reason += ";parent-locators-not-validated";
        }
        if (diskType is 3 or 4)
        {
            if (!TryReadAt(stream, 0, 512, out var leadingFooter) ||
                !new ReadOnlySpan<byte>(leadingFooter).SequenceEqual(footer))
            {
                result.Confidence = "Medium";
                result.Reason += ";leading-footer-not-validated";
            }
        }
        return true;
    }

    private static bool TryValidateVhdFooter(ReadOnlySpan<byte> footer, out uint diskType, out ulong dataOffset, out ulong currentSize)
    {
        diskType = 0;
        dataOffset = 0;
        currentSize = 0;
        if (footer.Length != 512 || !footer.Slice(0, 8).SequenceEqual("conectix"u8) ||
            (ReadUInt32BigEndian(footer, 8) & 0xFFFFFFFCu) != 0 || (ReadUInt32BigEndian(footer, 8) & 2) == 0 ||
            ReadUInt32BigEndian(footer, 12) != 0x00010000 || footer[84] > 1) return false;
        dataOffset = ReadUInt64(footer, 16, littleEndian: false);
        ulong originalSize = ReadUInt64(footer, 40, littleEndian: false);
        currentSize = ReadUInt64(footer, 48, littleEndian: false);
        uint geometry = ReadUInt32BigEndian(footer, 56);
        diskType = ReadUInt32BigEndian(footer, 60);
        bool uniqueId = false;
        for (int index = 68; index < 84; index++) uniqueId |= footer[index] != 0;
        if (diskType is < 2 or > 4 || originalSize == 0 || currentSize == 0 ||
            (originalSize & 511) != 0 || (currentSize & 511) != 0 ||
            geometry == 0 || (geometry >> 16) == 0 || ((geometry >> 8) & 0xFF) is 0 or > 16 || (geometry & 0xFF) == 0 || !uniqueId) return false;
        return ComputeVhdChecksum(footer, 64) == ReadUInt32BigEndian(footer, 64);
    }

    private static bool TryValidateVhdDynamicHeader(ReadOnlySpan<byte> header, long fileLength, uint diskType,
        ulong currentSize, out VhdBatInfo bat)
    {
        bat = default;
        if (header.Length != 1024 || !header.Slice(0, 8).SequenceEqual("cxsparse"u8) ||
            ReadUInt64(header, 8, littleEndian: false) != ulong.MaxValue || ReadUInt32BigEndian(header, 24) != 0x00010000 ||
            ComputeVhdChecksum(header, 36) != ReadUInt32BigEndian(header, 36)) return false;
        ulong tableOffset = ReadUInt64(header, 16, littleEndian: false);
        uint entries = ReadUInt32BigEndian(header, 28);
        uint blockSize = ReadUInt32BigEndian(header, 32);
        ulong tableLength = ((ulong)entries * 4 + 511) & ~511UL;
        ulong requiredEntries = blockSize == 0 ? ulong.MaxValue :
            currentSize / blockSize + (currentSize % blockSize == 0 ? 0UL : 1UL);
        if (entries == 0 || blockSize < 512 * 1024 || (blockSize & (blockSize - 1)) != 0 ||
            requiredEntries != entries ||
            tableOffset < 1536 || (tableOffset & 511) != 0 || tableOffset > (ulong)fileLength || tableLength > (ulong)fileLength - tableOffset) return false;
        if (diskType == 4)
        {
            bool parentId = false;
            for (int index = 40; index < 56; index++) parentId |= header[index] != 0;
            if (!parentId) return false;
        }
        bat = new VhdBatInfo(tableOffset, tableLength, entries, blockSize);
        return true;
    }

    private static uint ComputeVhdChecksum(ReadOnlySpan<byte> data, int checksumOffset)
    {
        uint sum = 0;
        for (int index = 0; index < data.Length; index++)
            if (index < checksumOffset || index >= checksumOffset + 4) sum += data[index];
        return ~sum;
    }

    private static bool TryValidateParquetMetadata(ReadOnlySpan<byte> metadata, long dataEnd, out bool encryptedColumns)
    {
        encryptedColumns = false;
        int cursor = 0;
        short previousField = 0;
        var fields = new System.Collections.Generic.HashSet<short>();
        bool version = false, schema = false, rows = false, rowGroups = false;
        long declaredRows = 0, rowGroupRows = 0;
        int rowGroupCount = 0, schemaLeafCount = -1, rowGroupColumnCount = -1;
        bool stopped = false;
        while (cursor < metadata.Length)
        {
            byte header = metadata[cursor++];
            if (header == 0) { stopped = true; break; }
            int type = header & 0x0F;
            int delta = header >> 4;
            int decodedField = delta == 0 ? ReadCompactFieldId(metadata, ref cursor) : previousField + delta;
            if (decodedField is <= 0 or > short.MaxValue) return false;
            short field = (short)decodedField;
            if (!fields.Add(field)) return false;
            previousField = field;
            if (field == 1)
            {
                if (type != 5 || !TryReadCompactInt32(metadata, ref cursor, out int fileVersion) || fileVersion is not (1 or 2)) return false;
                version = true;
            }
            else if (field == 2) { if (type != 9 || !TryValidateParquetSchemaList(metadata, ref cursor, out schemaLeafCount)) return false; schema = true; }
            else if (field == 3)
            {
                if (type != 6 || !TryReadCompactInt64(metadata, ref cursor, out declaredRows) || declaredRows < 0) return false;
                rows = true;
            }
            else if (field == 4) { if (type != 9 || !TryValidateParquetRowGroups(metadata, ref cursor, dataEnd, out rowGroupCount, out rowGroupRows, out rowGroupColumnCount, out encryptedColumns)) return false; rowGroups = true; }
            else if (!SkipCompactValue(metadata, ref cursor, type, 0)) return false;
        }
        return stopped && cursor == metadata.Length && version && schema && rows && rowGroups &&
               rowGroupRows == declaredRows && (declaredRows == 0 || rowGroupCount > 0) &&
               (rowGroupCount == 0 || rowGroupColumnCount == schemaLeafCount);
    }

    private static bool TryValidateParquetSchemaList(ReadOnlySpan<byte> src, ref int cursor, out int leafCount)
    {
        leafCount = 0;
        if (cursor >= src.Length) return false;
        byte listHeader = src[cursor++];
        int count = listHeader >> 4;
        if ((listHeader & 0x0F) != 12) return false;
        if (count == 15)
        {
            if (!TryReadCompactVarint(src, ref cursor, out ulong longCount) || longCount > int.MaxValue) return false;
            count = (int)longCount;
        }
        if (count == 0 || count > src.Length - cursor) return false;
        int openSlots = 1;
        for (int index = 0; index < count; index++)
        {
            if (openSlots-- <= 0 || !TryReadParquetSchemaElement(src, ref cursor,
                    out bool hasType, out bool hasRepetition, out bool hasChildren, out int children)) return false;
            if (index == 0)
            {
                if (hasType || hasRepetition || !hasChildren) return false;
            }
            else if (!hasRepetition || (children > 0 ? hasType : !hasType)) return false;
            if (index != 0 && children == 0) leafCount++;
            if (children > count - index - 1 || openSlots > int.MaxValue - children) return false;
            openSlots += children;
        }
        return openSlots == 0;
    }

    private static bool TryReadParquetSchemaElement(ReadOnlySpan<byte> src, ref int cursor,
        out bool hasType, out bool hasRepetition, out bool hasChildren, out int children)
    {
        hasType = false;
        hasRepetition = false;
        hasChildren = false;
        children = 0;
        bool name = false;
        int physicalType = -1;
        bool hasTypeLength = false;
        short previous = 0;
        var fields = new System.Collections.Generic.HashSet<short>();
        while (cursor < src.Length)
        {
            byte header = src[cursor++];
            if (header == 0) return name && (physicalType == 7 ? hasTypeLength : !hasTypeLength);
            int delta = header >> 4;
            int decodedField = delta == 0 ? ReadCompactFieldId(src, ref cursor) : previous + delta;
            if (decodedField is <= 0 or > short.MaxValue) return false;
            short field = (short)decodedField;
            int type = header & 0x0F;
            if (!fields.Add(field)) return false;
            if (field == 1)
            {
                if (type != 5 || !TryReadCompactInt32(src, ref cursor, out int decodedPhysicalType) ||
                    decodedPhysicalType is < 0 or > 7) return false;
                hasType = true;
                physicalType = decodedPhysicalType;
            }
            else if (field == 2)
            {
                if (type != 5 || !TryReadCompactInt32(src, ref cursor, out int typeLength) || typeLength <= 0) return false;
                hasTypeLength = true;
            }
            else if (field == 3)
            {
                if (type != 5 || !TryReadCompactInt32(src, ref cursor, out int repetition) || repetition is < 0 or > 2) return false;
                hasRepetition = true;
            }
            else if (field == 4)
            {
                if (type != 8 || !TryReadCompactVarint(src, ref cursor, out ulong length) ||
                    length == 0 || length > (ulong)(src.Length - cursor)) return false;
                cursor += (int)length;
                name = true;
            }
            else if (field == 5)
            {
                if (type != 5 || !TryReadCompactInt32(src, ref cursor, out children) || children < 0) return false;
                hasChildren = true;
            }
            else if (!SkipCompactValue(src, ref cursor, type, 1)) return false;
            previous = field;
        }
        return false;
    }

    private static short ReadCompactFieldId(ReadOnlySpan<byte> src, ref int cursor)
    {
        return TryReadCompactVarint(src, ref cursor, out ulong value) && value <= ushort.MaxValue
            ? (short)((long)(value >> 1) ^ -(long)(value & 1)) : (short)-1;
    }

    private static bool SkipCompactList(ReadOnlySpan<byte> src, ref int cursor, bool requireNonEmpty, int depth, int? requiredElementType = null)
    {
        if (cursor >= src.Length || depth > 8) return false;
        byte header = src[cursor++];
        int count = header >> 4;
        int elementType = header & 0x0F;
        if (requiredElementType.HasValue && elementType != requiredElementType.Value) return false;
        if (count == 15)
        {
            if (!TryReadCompactVarint(src, ref cursor, out ulong longCount) || longCount > int.MaxValue) return false;
            count = (int)longCount;
        }
        if (requireNonEmpty && count == 0) return false;
        if (count > src.Length - cursor) return false;
        if (elementType is 1 or 2)
        {
            for (int i = 0; i < count; i++)
                if (src[cursor++] is not (1 or 2)) return false;
            return true;
        }
        for (int i = 0; i < count; i++) if (!SkipCompactValue(src, ref cursor, elementType, depth + 1)) return false;
        return true;
    }

    private static bool SkipCompactValue(ReadOnlySpan<byte> src, ref int cursor, int type, int depth)
    {
        if (depth > 8) return false;
        if (type is 1 or 2) return true;
        if (type is 3) return cursor++ < src.Length;
        if (type is 4 or 5 or 6) return TryReadCompactVarint(src, ref cursor, out _);
        if (type == 7) { if (cursor + 8 > src.Length) return false; cursor += 8; return true; }
        if (type == 8) { if (!TryReadCompactVarint(src, ref cursor, out ulong length) || length > (ulong)(src.Length - cursor)) return false; cursor += (int)length; return true; }
        if (type == 9) return SkipCompactList(src, ref cursor, false, depth + 1);
        if (type == 12)
        {
            short previous = 0;
            var fields = new System.Collections.Generic.HashSet<short>();
            while (cursor < src.Length)
            {
                byte header = src[cursor++];
                if (header == 0) return true;
                int delta = header >> 4;
                int decodedField = delta == 0 ? ReadCompactFieldId(src, ref cursor) : previous + delta;
                if (decodedField is <= 0 or > short.MaxValue) return false;
                short field = (short)decodedField;
                if (!fields.Add(field) || !SkipCompactValue(src, ref cursor, header & 0x0F, depth + 1)) return false;
                previous = field;
            }
        }
        return false;
    }

    private static bool TryReadCompactVarint(ReadOnlySpan<byte> src, ref int cursor, out ulong value)
    {
        value = 0;
        for (int shift = 0; shift < 64 && cursor < src.Length; shift += 7)
        {
            byte current = src[cursor++];
            if (shift == 63 && (current & 0x7F) > 1) return false;
            value |= (ulong)(current & 0x7F) << shift;
            if ((current & 0x80) == 0) return true;
        }
        return false;
    }

    private static bool TryReadCompactInt64(ReadOnlySpan<byte> src, ref int cursor, out long value)
    {
        value = 0;
        if (!TryReadCompactVarint(src, ref cursor, out ulong encoded)) return false;
        value = (long)(encoded >> 1) ^ -((long)encoded & 1L);
        return true;
    }

    private static bool TryReadCompactInt32(ReadOnlySpan<byte> src, ref int cursor, out int value)
    {
        value = 0;
        if (!TryReadCompactVarint(src, ref cursor, out ulong encoded) || encoded > uint.MaxValue) return false;
        uint compact = (uint)encoded;
        value = (int)(compact >> 1) ^ -((int)compact & 1);
        return true;
    }

    private static bool TryValidateArrowFooter(ReadOnlySpan<byte> footer, long dataRegionEnd)
    {
        if (footer.Length < 16) return false;
        uint root = ReadUInt32LittleEndian(footer, 0);
        if (root > int.MaxValue || root + 8 > footer.Length) return false;
        int table = (int)root;
        if (!TryGetArrowVtable(footer, table, 8, out int vtable, out ushort objectLength)) return false;
        ushort vtableLength = ReadUInt16LittleEndian(footer, vtable);
        ushort versionOffset = ReadUInt16LittleEndian(footer, vtable + 4);
        ushort schemaOffset = ReadUInt16LittleEndian(footer, vtable + 6);
        ushort dictionariesOffset = vtableLength >= 10 ? ReadUInt16LittleEndian(footer, vtable + 8) : (ushort)0;
        ushort recordBatchesOffset = vtableLength >= 12 ? ReadUInt16LittleEndian(footer, vtable + 10) : (ushort)0;
        if (objectLength < 8 || schemaOffset == 0 ||
            versionOffset != 0 && versionOffset + 2 > objectLength || schemaOffset + 4 > objectLength ||
            dictionariesOffset != 0 && dictionariesOffset + 4 > objectLength ||
            recordBatchesOffset != 0 && recordBatchesOffset + 4 > objectLength) return false;
        ushort version = versionOffset == 0 ? (ushort)0 : ReadUInt16LittleEndian(footer, table + versionOffset);
        if (version > 4) return false;
        uint schemaRelative = ReadUInt32LittleEndian(footer, table + schemaOffset);
        ulong schemaTableValue = (ulong)table + schemaOffset + schemaRelative;
        if (schemaRelative < 4 || schemaTableValue + 4 > (ulong)footer.Length) return false;
        int schemaTable = (int)schemaTableValue;
        if (!TryValidateArrowSchema(footer, schemaTable)) return false;
        var ranges = new System.Collections.Generic.List<(ulong Start, ulong End)>();
        if (!TryValidateArrowBlockVector(footer, table, dictionariesOffset, dataRegionEnd, ranges) ||
            !TryValidateArrowBlockVector(footer, table, recordBatchesOffset, dataRegionEnd, ranges)) return false;
        ranges.Sort((left, right) => left.Start.CompareTo(right.Start));
        for (int index = 1; index < ranges.Count; index++)
            if (ranges[index].Start < ranges[index - 1].End) return false;
        return true;
    }

    private static bool TryValidateArrowSchema(ReadOnlySpan<byte> footer, int schemaTable)
    {
        if (!TryGetArrowVtable(footer, schemaTable, 8, out int vtable, out ushort objectLength)) return false;
        ushort fieldsOffset = ReadUInt16LittleEndian(footer, vtable + 6);
        if (fieldsOffset == 0 || fieldsOffset + 4 > objectLength) return false;
        int field = schemaTable + fieldsOffset;
        uint relative = ReadUInt32LittleEndian(footer, field);
        if (relative < 4 || (ulong)field + relative + 4 > (ulong)footer.Length) return false;
        int vector = checked(field + (int)relative);
        uint count = ReadUInt32LittleEndian(footer, vector);
        if (count > 1_000_000 || (ulong)vector + 4UL + (ulong)count * 4UL > (ulong)footer.Length) return false;
        for (uint index = 0; index < count; index++)
        {
            int item = checked(vector + 4 + (int)index * 4);
            uint itemRelative = ReadUInt32LittleEndian(footer, item);
            if (itemRelative < 4 || (ulong)item + itemRelative + 4 > (ulong)footer.Length ||
                !TryGetArrowVtable(footer, checked(item + (int)itemRelative), 4, out _, out _)) return false;
        }
        return true;
    }

    private static bool TryValidateArrowBlockVector(ReadOnlySpan<byte> footer, int table, ushort fieldOffset,
        long dataRegionEnd, System.Collections.Generic.List<(ulong Start, ulong End)> ranges)
    {
        if (fieldOffset == 0) return true;
        int field = table + fieldOffset;
        uint relative = ReadUInt32LittleEndian(footer, field);
        if (relative < 4 || (ulong)field + relative + 4 > (ulong)footer.Length) return false;
        int vector = checked(field + (int)relative);
        uint count = ReadUInt32LittleEndian(footer, vector);
        if (count > 1_000_000 || (ulong)vector + 4UL + (ulong)count * 24UL > (ulong)footer.Length) return false;
        for (uint index = 0; index < count; index++)
        {
            int block = checked(vector + 4 + (int)index * 24);
            long offset = unchecked((long)ReadUInt64(footer, block, true));
            int metadataLength = unchecked((int)ReadUInt32LittleEndian(footer, block + 8));
            long bodyLength = unchecked((long)ReadUInt64(footer, block + 16, true));
            if (offset < 8 || (offset & 7) != 0 || metadataLength <= 0 || (metadataLength & 7) != 0 || bodyLength < 0) return false;
            ulong start = (ulong)offset;
            ulong total = (ulong)metadataLength + (ulong)bodyLength;
            if (total > ulong.MaxValue - start || start + total > (ulong)dataRegionEnd) return false;
            ranges.Add((start, start + total));
        }
        return true;
    }

    private static bool TryGetArrowVtable(ReadOnlySpan<byte> footer, int table, int minimumVtableLength,
        out int vtable, out ushort objectLength)
    {
        vtable = 0;
        objectLength = 0;
        if (table < 0 || table + 4 > footer.Length) return false;
        int displacement = unchecked((int)ReadUInt32LittleEndian(footer, table));
        if (displacement == 0) return false;
        long vtableLocation = (long)table - displacement;
        if (vtableLocation < 0 || vtableLocation > int.MaxValue || vtableLocation + 4 > footer.Length) return false;
        vtable = (int)vtableLocation;
        ushort vtableLength = ReadUInt16LittleEndian(footer, vtable);
        objectLength = ReadUInt16LittleEndian(footer, vtable + 2);
        return vtableLength >= minimumVtableLength && vtable + vtableLength <= footer.Length &&
               objectLength >= 4 && table + objectLength <= footer.Length;
    }

    private static bool TryValidateVhdxHeader(ReadOnlySpan<byte> header)
    {
        if (header.Length != 4096 || !header.Slice(0, 4).SequenceEqual("head"u8) ||
            ReadUInt16LittleEndian(header, 64) != 0 || ReadUInt16LittleEndian(header, 66) != 1 ||
            ReadUInt64(header, 8, true) == 0) return false;
        uint stored = ReadUInt32LittleEndian(header, 4);
        return stored != 0 && ComputeCrc32C(header, 4, 4) == stored;
    }

    private readonly struct VhdxRegions
    {
        internal VhdxRegions(ulong batOffset, uint batLength, ulong metadataOffset, uint metadataLength)
        { BatOffset = batOffset; BatLength = batLength; MetadataOffset = metadataOffset; MetadataLength = metadataLength; }
        internal ulong BatOffset { get; }
        internal uint BatLength { get; }
        internal ulong MetadataOffset { get; }
        internal uint MetadataLength { get; }
    }

    private static bool TryFindVhdxRegions(ReadOnlySpan<byte> file, out VhdxRegions regions)
    {
        if (TryValidateVhdxRegionTable(file.Slice(192 * 1024, 64 * 1024), file.Length, out regions)) return true;
        return TryValidateVhdxRegionTable(file.Slice(256 * 1024, 64 * 1024), file.Length, out regions);
    }

    private static bool TryValidateVhdxRegionTable(ReadOnlySpan<byte> table, long fileLength, out VhdxRegions regions)
    {
        regions = default;
        if (table.Length != 64 * 1024 || !table.Slice(0, 4).SequenceEqual("regi"u8)) return false;
        uint entries = ReadUInt32LittleEndian(table, 8);
        if (entries is < 1 or > 2047 || ReadUInt32LittleEndian(table, 12) != 0 ||
            ComputeCrc32C(table, 4, 4) != ReadUInt32LittleEndian(table, 4)) return false;
        bool bat = false;
        bool metadata = false;
        ulong batOffset = 0, batEnd = 0, metadataOffset = 0, metadataEnd = 0;
        var batGuid = new byte[] { 0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08 };
        var metadataGuid = new byte[] { 0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E };
        for (uint i = 0; i < entries; i++)
        {
            int offset = checked(16 + (int)i * 32);
            var guid = table.Slice(offset, 16);
            ulong fileOffset = ReadUInt64(table, offset + 16, true);
            uint length = ReadUInt32LittleEndian(table, offset + 24);
            uint flags = ReadUInt32LittleEndian(table, offset + 28);
            if (length == 0 || (length & 0xFFFFF) != 0 || fileOffset < 0x100000 || (fileOffset & 0xFFFFF) != 0 ||
                fileOffset > (ulong)fileLength || length > (ulong)fileLength - fileOffset || flags > 1) return false;
            ulong end = fileOffset + length;
            if (guid.SequenceEqual(batGuid))
            {
                if (bat || flags != 1) return false;
                bat = true;
                batOffset = fileOffset;
                batEnd = end;
            }
            else if (guid.SequenceEqual(metadataGuid))
            {
                if (metadata || flags != 1) return false;
                metadata = true;
                metadataOffset = fileOffset;
                metadataEnd = end;
            }
            else if (flags == 1) return false;
        }
        if (!bat || !metadata || !(batEnd <= metadataOffset || metadataEnd <= batOffset)) return false;
        regions = new VhdxRegions(batOffset, checked((uint)(batEnd - batOffset)), metadataOffset, checked((uint)(metadataEnd - metadataOffset)));
        return true;
    }

    private static bool TryValidateVhdxMetadata(ReadOnlySpan<byte> file, VhdxRegions regions)
    {
        if (regions.MetadataOffset > int.MaxValue || regions.MetadataLength > int.MaxValue ||
            regions.MetadataOffset + regions.MetadataLength > (ulong)file.Length) return false;
        return TryValidateVhdxMetadata(file.Slice((int)regions.MetadataOffset, (int)regions.MetadataLength), regions.BatLength);
    }

    private static bool TryValidateVhdxMetadata(ReadOnlySpan<byte> metadata, uint batLength)
    {
        if (metadata.Length < 64 * 1024 || !metadata.Slice(0, 8).SequenceEqual("metadata"u8) ||
            ReadUInt16LittleEndian(metadata, 8) != 0) return false;
        ushort entryCount = ReadUInt16LittleEndian(metadata, 10);
        if (entryCount is < 5 or > 2047 || 32L + entryCount * 32L > metadata.Length) return false;
        var fileParametersGuid = new byte[] { 0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B };
        var virtualSizeGuid = new byte[] { 0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8 };
        var logicalSectorGuid = new byte[] { 0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47, 0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F };
        var physicalSectorGuid = new byte[] { 0xC7, 0x48, 0xA3, 0xCD, 0x5D, 0x44, 0x71, 0x44, 0x9C, 0xC9, 0xE9, 0x88, 0x52, 0x51, 0xC5, 0x56 };
        var diskIdGuid = new byte[] { 0xAB, 0x12, 0xCA, 0xBE, 0xE6, 0xB2, 0x23, 0x45, 0x93, 0xEF, 0xC3, 0x09, 0xE0, 0x00, 0xC7, 0x46 };
        uint blockSize = 0, logicalSector = 0, physicalSector = 0;
        ulong virtualSize = 0;
        bool fileParameters = false, size = false, logical = false, physical = false, diskId = false;
        for (int index = 0; index < entryCount; index++)
        {
            int entry = 32 + index * 32;
            uint offset = ReadUInt32LittleEndian(metadata, entry + 16);
            uint length = ReadUInt32LittleEndian(metadata, entry + 20);
            if (offset < 64 * 1024 || length == 0 || (ulong)offset + length > (ulong)metadata.Length ||
                metadata[entry + 27] != 0 || ReadUInt32LittleEndian(metadata, entry + 28) != 0) return false;
            var guid = metadata.Slice(entry, 16);
            if (guid.SequenceEqual(fileParametersGuid))
            {
                if (fileParameters || length != 8) return false;
                blockSize = ReadUInt32LittleEndian(metadata, (int)offset);
                if (blockSize < 1024 * 1024 || blockSize > 256 * 1024 * 1024 || (blockSize & (blockSize - 1)) != 0 ||
                    (ReadUInt32LittleEndian(metadata, (int)offset + 4) & ~3u) != 0) return false;
                fileParameters = true;
            }
            else if (guid.SequenceEqual(virtualSizeGuid))
            {
                if (size || length != 8) return false;
                virtualSize = ReadUInt64(metadata, (int)offset, true); size = virtualSize != 0;
            }
            else if (guid.SequenceEqual(logicalSectorGuid))
            {
                if (logical || length != 4) return false;
                logicalSector = ReadUInt32LittleEndian(metadata, (int)offset); logical = logicalSector is 512 or 4096;
            }
            else if (guid.SequenceEqual(physicalSectorGuid))
            {
                if (physical || length != 4) return false;
                physicalSector = ReadUInt32LittleEndian(metadata, (int)offset); physical = physicalSector is 512 or 4096;
            }
            else if (guid.SequenceEqual(diskIdGuid))
            {
                if (diskId || length != 16 || IsAllZero(metadata.Slice((int)offset, 16))) return false;
                diskId = true;
            }
        }
        if (!fileParameters || !size || !logical || !physical || !diskId || physicalSector < logicalSector ||
            virtualSize % logicalSector != 0) return false;
        ulong requiredBatEntries = (virtualSize - 1) / blockSize + 1;
        return requiredBatEntries <= batLength / 8UL;
    }

    private static uint ComputeCrc32C(ReadOnlySpan<byte> data, int zeroOffset, int zeroLength)
    {
        uint crc = uint.MaxValue;
        for (int i = 0; i < data.Length; i++)
        {
            byte value = i >= zeroOffset && i < zeroOffset + zeroLength ? (byte)0 : data[i];
            crc ^= value;
            for (int bit = 0; bit < 8; bit++) crc = (crc & 1) != 0 ? (crc >> 1) ^ 0x82F63B78u : crc >> 1;
        }
        return ~crc;
    }

    private static bool TryReadAt(Stream stream, long offset, int count, out byte[] bytes)
    {
        bytes = new byte[count];
        if (offset < 0 || offset + count > stream.Length) return false;
        stream.Seek(offset, SeekOrigin.Begin);
        int total = 0;
        while (total < count)
        {
            int read = stream.Read(bytes, total, count - total);
            if (read <= 0) return false;
            total += read;
        }
        return true;
    }

    private static bool MatchesAt(Stream stream, long offset, ReadOnlySpan<byte> expected)
        => TryReadAt(stream, offset, expected.Length, out var bytes) && new ReadOnlySpan<byte>(bytes).SequenceEqual(expected);

    private static bool TryParseArSize(ReadOnlySpan<byte> field, out long value)
    {
        value = 0;
        bool digit = false;
        for (int i = 0; i < field.Length; i++)
        {
            byte current = field[i];
            if (current == (byte)' ') continue;
            if (current is < (byte)'0' or > (byte)'9') return false;
            digit = true;
            if (value > (long.MaxValue - (current - (byte)'0')) / 10) return false;
            value = value * 10 + current - (byte)'0';
        }
        return digit;
    }

    private static string ParseArName(ReadOnlySpan<byte> field)
    {
        int length = field.Length;
        while (length > 0 && field[length - 1] == (byte)' ') length--;
        if (length > 0 && field[length - 1] == (byte)'/') length--;
        return System.Text.Encoding.ASCII.GetString(field.Slice(0, length).ToArray());
    }
}
