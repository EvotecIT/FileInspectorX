using FileInspectorX;
using Xunit;

namespace FileInspectorX.Tests;

public class FileInspectorDetectionParityTests
{
    [Fact]
    public void DetectSpan_TarHeader_DetectsTar()
    {
        var data = new byte[265];
        var sig = System.Text.Encoding.ASCII.GetBytes("ustar");
        System.Array.Copy(sig, 0, data, 257, sig.Length);
        var det = FileInspector.Detect(data);
        Assert.NotNull(det);
        Assert.Equal("tar", det!.Extension);
    }

    [Fact]
    public void DetectSpan_CabHeader_DetectsCab()
    {
        var data = CreateCab();
        var det = FileInspector.Detect(data);
        Assert.NotNull(det);
        Assert.Equal("cab", det!.Extension);
    }

    [Theory]
    [InlineData(".TIFF", "tif")]
    [InlineData("pfx", "p12")]
    [InlineData("pgp", "gpg")]
    [InlineData("jpe", "jpg")]
    [InlineData("jfif", "jpeg")]
    [InlineData("gzip", "gz")]
    public void AlternateSuffixMatchesItsDetectedFormat(string declared, string detected)
    {
        var result = new ContentTypeDetectionResult { Extension = detected };
        Assert.False(FileInspector.CompareDeclaredDetailed(declared, result).Mismatch);
        Assert.True(FileInspector.CompareDeclaredDetailed("pdf", result).Mismatch);
    }

    [Fact]
    public void CabinetRequiresUpdateMembersToMatchMsu()
    {
        Assert.True(FileInspector.CompareDeclared("msu", FileInspector.Detect(CreateCab())).Mismatch);
        var names = new[] { "WSUSSCAN.cab", "Windows10.0-KB123-x64.cab", "Windows10.0-KB123-x64.xml" };
        int offset = 44 + names.Sum(name => 17 + name.Length);
        var data = new byte[offset + 8 + names.Length];
        Array.Copy(CreateCab(), data, 44);
        BitConverter.GetBytes(data.Length).CopyTo(data, 8);
        data[28] = (byte)names.Length;
        BitConverter.GetBytes(offset).CopyTo(data, 36);
        data[40] = 1;
        int cursor = 44;
        for (int i = 0; i < names.Length; i++)
        {
            data[cursor] = 1;
            data[cursor + 4] = (byte)i;
            System.Text.Encoding.ASCII.GetBytes(names[i]).CopyTo(data, cursor + 16);
            cursor += 17 + names[i].Length;
        }
        data[offset + 4] = data[offset + 6] = (byte)names.Length;
        foreach (var result in new[] { FileInspector.Detect(data), FileInspector.Detect(new MemoryStream(data)) })
        {
            Assert.Equal("cab", result?.Extension);
            Assert.Equal("msu", result?.GuessedExtension);
            Assert.False(FileInspector.CompareDeclaredDetailed(".MSU", result).Mismatch);
        }
        data[60] = (byte)'X';
        Assert.True(FileInspector.CompareDeclared("msu", FileInspector.Detect(data)).Mismatch);
    }

    [Theory]
    [InlineData("TXLIC1", "txlic")]
    [InlineData("GXLIC1", "gxlic")]
    public void OfflineLicenseRequiresCompleteContainerAndMatchingChecksum(string magic, string extension)
    {
        // Synthetic compact token with a precomputed CRC. No real claims or signing material.
        var payload = System.Text.Encoding.ASCII.GetBytes("e30." + string.Concat(Enumerable.Repeat("YWFh", 310)) + ".AA");
        var data = new byte[15 + payload.Length];
        System.Text.Encoding.ASCII.GetBytes(magic).CopyTo(data, 0);
        BitConverter.GetBytes(payload.Length).CopyTo(data, 7);
        payload.CopyTo(data, 11);
        BitConverter.GetBytes(1786907089u).CopyTo(data, data.Length - 4);
        Assert.Equal(extension, FileInspector.Detect(data)?.Extension);
        using var stream = new MemoryStream(data);
        Assert.Equal(extension, FileInspector.Detect(stream)?.Extension);
        var analysis = FileInspector.Inspect(data, new FileInspector.DetectionOptions(), "product." + extension);
        Assert.DoesNotContain("file-policy:declared-type-mismatch", FileInspector.EvaluateAcceptance(analysis, "product." + extension).Reasons);
        data[11] ^= 1;
        Assert.NotEqual(extension, FileInspector.Detect(data)?.Extension);
    }

    private static byte[] CreateCab()
    {
        var data = new byte[62];
        System.Text.Encoding.ASCII.GetBytes("MSCF").CopyTo(data, 0);
        BitConverter.GetBytes((uint)data.Length).CopyTo(data, 8);
        BitConverter.GetBytes(44u).CopyTo(data, 16);
        data[24] = 3;
        data[25] = 1;
        BitConverter.GetBytes((ushort)1).CopyTo(data, 26);
        BitConverter.GetBytes((ushort)1).CopyTo(data, 28);
        BitConverter.GetBytes((uint)data.Length).CopyTo(data, 36);
        BitConverter.GetBytes((ushort)0).CopyTo(data, 52);
        data[60] = (byte)'a';
        return data;
    }
}
