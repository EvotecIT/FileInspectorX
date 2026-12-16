using System;
using System.IO;
using System.Text;
using Xunit;

namespace FileInspectorX.Tests;

public class MsiOleCfDetectionTests
{
    [Theory]
    [InlineData(".msi", null, false)]
    [InlineData(".msi", "stored.upload", true)]
    [InlineData(".upload", "original.MSI", true)]
    [InlineData(".upload", "original.doc", true)]
    public void Analyze_DoesNotTreatGenericCompoundFileAsMsiByName(string extension, string? declared, bool inspect)
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + extension);
        var bytes = new byte[1536];
        byte[] signature = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
        signature.CopyTo(bytes, 0);
        bytes[0x1A] = 3;
        bytes[0x1C] = 0xFE;
        bytes[0x1D] = 0xFF;
        bytes[0x1E] = 9;
        bytes[0x20] = 6;
        bytes[0x2C] = 1;
        bytes[0x30] = 1;
        var root = Encoding.Unicode.GetBytes("Root Entry\0");
        root.CopyTo(bytes, 1024);
        bytes[1024 + 0x40] = (byte)root.Length;
        bytes[1024 + 0x42] = 5;

        try
        {
            File.WriteAllBytes(path, bytes);
            var result = FileInspector.Analyze(path, new FileInspector.DetectionOptions
            {
                IncludeInstaller = inspect,
                DeclaredFileName = declared,
                IncludeAuthenticode = false,
                IncludePermissions = false
            });
            Assert.Equal("ole2", result.Detection?.Extension);
            Assert.Null(result.Installer);
            bool candidate = inspect && (extension == ".msi" || declared == "original.MSI");
            Assert.Equal(candidate, result.MsiInspection != null);
        }
        finally { File.Delete(path); }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(110)]
    public void OleCfbf_WithMsiDirectoryNames_IsDetectedAsMsi(int declaredFatSectorCount)
    {
        var tmp = Path.GetTempFileName();
        try
        {
            // Build a bounded compound-file directory fixture at standard sector offsets.
            // Header 512 bytes
            var header = new byte[512];
            // Signature D0 CF 11 E0 A1 B1 1A E1
            var sig = new byte[]{0xD0,0xCF,0x11,0xE0,0xA1,0xB1,0x1A,0xE1};
            Array.Copy(sig, 0, header, 0, sig.Length);
            header[0x1A] = 0x03; // major version 3
            header[0x1C] = 0xFE; header[0x1D] = 0xFF; // little-endian byte order
            // sector size shift (0x1E) = 9 => 512 bytes
            header[0x1E] = 0x09; header[0x1F] = 0x00;
            header[0x20] = 0x06; // mini-sector shift
            // Large files can declare more FAT sectors than fit in the 109 header DIFAT slots.
            // The bounded reader can still use the valid header entries it has available.
            BitConverter.TryWriteBytes(new Span<byte>(header, 0x2C, 4), declaredFatSectorCount);
            // Directory start SID (0x30) = 2 (offset 1536).
            BitConverter.TryWriteBytes(new Span<byte>(header, 0x30, 4), 2);
            // DIFAT first entry at 0x4C = FAT sector SID 0
            BitConverter.TryWriteBytes(new Span<byte>(header, 0x4C, 4), 0);

            // FAT sector (512 bytes) at sector zero => offset 512.
            var fat = new byte[512];
            // Mark directory sector (SID 2) as end of chain
            // Entries are 32-bit LE; place ENDOFCHAIN at index 2
            const int ENDOFCHAIN = unchecked((int)0xFFFFFFFE);
            BitConverter.TryWriteBytes(new Span<byte>(fat, 2*4, 4), ENDOFCHAIN);

            // Directory sector (512 bytes) at SID 2 => offset 1536.
            var dir = new byte[512];
            WriteDirName(dir, 0, "SummaryInformation");
            WriteDirName(dir, 128, "Property");
            WriteDirName(dir, 256, "Directory");

            using (var fs = File.Create(tmp))
            {
                fs.Write(header, 0, header.Length);
                fs.Position = 512;
                fs.Write(fat, 0, fat.Length);
                fs.Position = 1536;
                fs.Write(dir, 0, dir.Length);
            }

            var bytes = File.ReadAllBytes(tmp);
            using var stream = new MemoryStream(bytes, writable: false) { Position = 3 };
            foreach (var det in new[]
            {
                FileInspector.Detect(tmp), FileInspector.Detect(bytes),
                FileInspector.Detect(bytes.AsMemory()), FileInspector.Detect(bytes.AsSpan()),
                FileInspector.Detect(stream)
            })
            {
                Assert.NotNull(det);
                Assert.Equal("msi", det!.Extension);
                Assert.Equal("Medium", det.Confidence);
                Assert.Contains("sector-chains-partial", det.Reason, StringComparison.Ordinal);
            }
            Assert.Equal(3, stream.Position);
        }
        finally { try { File.Delete(tmp); } catch { } }

        static void WriteDirName(byte[] buf, int offset, string name)
        {
            // Write UTF-16LE name at entry start, set name length (0x40) in bytes incl. null
            var bytes = Encoding.Unicode.GetBytes(name + "\0");
            Array.Copy(bytes, 0, buf, offset, Math.Min(bytes.Length, 64));
            ushort len = (ushort)Math.Min(bytes.Length, 128);
            buf[offset + 0x40] = (byte)(len & 0xFF);
            buf[offset + 0x41] = (byte)((len >> 8) & 0xFF);
            buf[offset + 0x42] = 2;
        }
    }
}
