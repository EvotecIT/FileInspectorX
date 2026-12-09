using System.Buffers.Binary;
using System.Text;
using Xunit;

namespace FileInspectorX.Tests;

public sealed class SystemFileDetectionTests
{
    [Theory]
    [InlineData("legacy")]
    [InlineData("hashed")]
    [InlineData("windows-8-v2")]
    [InlineData("modern-cache")]
    [InlineData("modern-index")]
    public void ExplorerThumbnailCachesHaveTheirOwnFormatAndMatchDb(string layout)
    {
        byte[] bytes = layout switch
        {
            "legacy" => CompoundDirectory("Catalog", "1"),
            "hashed" => CompoundDirectory("96_b83c5da903"),
            "windows-8-v2" => Hex("434D4D4D1C00000008000000000000001C0000001C00000000000000"),
            "modern-index" => Hex("00000000494D4D4D2000000000000000000000000000000000000000"),
            _ => Hex("434D4D4D2000000000000000000000001800000018000000")
        };

        AssertDetection(bytes, "thumbcache", "application/vnd.microsoft.windows.thumbnail-cache", "db");
        var detection = FileInspector.Detect(bytes.AsMemory());
        Assert.Equal("Windows thumbnail cache", FriendlyNames.GetTypeLabel(detection, new FileAnalysis()));
    }

    [Theory]
    [InlineData("Catalog", "ole2", "application/x-ole-storage")]
    [InlineData("WordDocument", "doc", "application/msword")]
    public void ACompoundFileNamedThumbsDbStillNeedsThumbnailEvidence(string stream, string extension, string mime)
    {
        byte[] bytes = CompoundDirectory(stream);
        var options = new FileInspector.DetectionOptions { DeclaredFileName = "Thumbs.db" };
        var result = FileInspector.Detect(bytes.AsMemory(), options);

        Assert.Equal(extension, result?.Extension);
        Assert.Equal(mime, result?.MimeType);
        Assert.True(FileInspector.CompareDeclaredDetailed("db", result).Mismatch);
    }

    [Fact]
    public void SqliteMatchesCommonDatabaseSuffixesAfterContentDetection()
    {
        var result = FileInspector.Detect("SQLite format 3\0"u8);

        Assert.Equal("sqlite", result?.Extension);
        Assert.False(FileInspector.CompareDeclaredDetailed("db", result).Mismatch);
        Assert.False(FileInspector.CompareDeclaredDetailed("sqlite3", result).Mismatch);
    }

    [Theory]
    [InlineData(false, "sys")]
    [InlineData(true, "dll")]
    public void PortableDetectionKeepsNativePeAndDllDistinct(bool dll, string extension)
    {
        byte[] bytes = TestHelpers.CreateMinimalPe(dll);
        if (!dll) bytes[0xdc] = 1; // IMAGE_SUBSYSTEM_NATIVE.

        AssertDetection(bytes, extension, "application/x-msdownload", extension);
        var result = FileInspector.Detect(bytes);
        Assert.True(FileInspector.CompareDeclaredDetailed("db", result).Mismatch);
        Assert.Equal(dll, FileInspector.CompareDeclaredDetailed("exe", result).Mismatch);
    }

    [Theory]
    [InlineData("ds_store", "application/x-apple-ds-store")]
    [InlineData("appledouble", "application/applefile")]
    public void MacMetadataRequiresAConsistentHeaderAndRanges(string extension, string mime)
    {
        var bytes = new byte[128];
        if (extension == "ds_store")
        {
            Hex("0000000142756431000000200000002000000020").CopyTo(bytes, 0);
        }
        else
        {
            Hex("0005160700020000").CopyTo(bytes, 0);
            Hex("0001000000090000002600000020").CopyTo(bytes, 24);
        }

        AssertDetection(bytes, extension, mime, extension);
        int sizeOffset = extension == "ds_store" ? 12 : 34;
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(sizeOffset), 256);
        using var stream = new MemoryStream(bytes, writable: false);
        Assert.NotEqual(extension, FileInspector.Detect(stream)?.Extension);
        Assert.NotEqual(extension, FileInspector.Detect(bytes.AsMemory())?.Extension);
    }

    private static void AssertDetection(byte[] bytes, string extension, string mime, string declaredExtension)
    {
        using var stream = new MemoryStream(bytes, writable: false);
        foreach (var result in new[] { FileInspector.Detect(bytes.AsMemory()), FileInspector.Detect(stream) })
        {
            Assert.Equal(extension, result?.Extension);
            Assert.Equal(mime, result?.MimeType);
            Assert.False(FileInspector.CompareDeclaredDetailed(declaredExtension, result).Mismatch);
        }
    }

    private static byte[] CompoundDirectory(params string[] streams)
    {
        var bytes = new byte[1536];
        Hex("D0CF11E0A1B11AE1").CopyTo(bytes, 0);
        bytes[0x1a] = 3;
        bytes[0x1c] = 0xfe;
        bytes[0x1d] = 0xff;
        bytes[0x1e] = 9;
        bytes[0x20] = 6;
        bytes[0x2c] = 1;
        bytes[0x30] = 1;
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(512), -3);
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(516), -2);
        WriteEntry(bytes.AsSpan(1024, 128), "Root Entry", 5);
        for (int i = 0; i < streams.Length; i++)
            WriteEntry(bytes.AsSpan(1152 + i * 128, 128), streams[i], 2);
        return bytes;
    }

    private static byte[] Hex(string text)
        => Enumerable.Range(0, text.Length / 2).Select(i => Convert.ToByte(text.Substring(i * 2, 2), 16)).ToArray();

    private static void WriteEntry(Span<byte> entry, string name, byte type)
    {
        byte[] encoded = Encoding.Unicode.GetBytes(name + '\0');
        encoded.AsSpan().CopyTo(entry);
        BinaryPrimitives.WriteUInt16LittleEndian(entry.Slice(64), (ushort)encoded.Length);
        entry[66] = type;
    }
}
