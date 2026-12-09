using System.IO.Compression;
using System.Text;
using System.Security.Cryptography.X509Certificates;

namespace FileInspectorX;

public static partial class FileInspector
{
    private static readonly Guid MsiPackageClassId = new Guid("000C1084-0000-0000-C000-000000000046");

    private static ContentTypeDetectionResult? TryRefineOle2Subtype(Stream stream) {
        try {
            // Stream names, rather than text stored in arbitrary payload sectors,
            // identify a compound-document subtype. Sector chains remain partial.
            if (TryGetOleDirectoryNames(stream, out var names, out var rootClassId, out bool completeFlatDirectory))
            {
                if (rootClassId == MsiPackageClassId)
                    return new ContentTypeDetectionResult { Extension = "msi", MimeType = "application/x-msi", Confidence = "Medium", Reason = "ole2:msi-cfbf;root-class-id;sector-chains-partial" };
                if (names.Any(nm => nm.Equals("WordDocument", StringComparison.OrdinalIgnoreCase)))
                    return new ContentTypeDetectionResult { Extension = "doc", MimeType = "application/msword", Confidence = "Medium", Reason = "ole2:word-cfbf;sector-chains-partial" };
                if (names.Any(nm => nm.Equals("Workbook", StringComparison.OrdinalIgnoreCase) || nm.Equals("Book", StringComparison.OrdinalIgnoreCase)))
                    return new ContentTypeDetectionResult { Extension = "xls", MimeType = "application/vnd.ms-excel", Confidence = "Medium", Reason = "ole2:xls-cfbf;sector-chains-partial" };
                if (names.Any(nm => nm.Equals("PowerPoint Document", StringComparison.OrdinalIgnoreCase)))
                    return new ContentTypeDetectionResult { Extension = "ppt", MimeType = "application/vnd.ms-powerpoint", Confidence = "Medium", Reason = "ole2:ppt-cfbf;sector-chains-partial" };
                bool hasSummary = names.Any(nm => nm.IndexOf("SummaryInformation", StringComparison.OrdinalIgnoreCase) >= 0 || (nm.Length > 0 && nm[0] == '\u0005' && nm.IndexOf("SummaryInformation", StringComparison.OrdinalIgnoreCase) >= 1));
                string[] msiNames = new [] { "Property", "Directory", "Feature", "Media", "Component", "File", "InstallExecuteSequence" };
                int hits = msiNames.Count(table => names.Contains(table, StringComparer.OrdinalIgnoreCase));
                if (hasSummary && hits >= 2)
                    return new ContentTypeDetectionResult { Extension = "msi", MimeType = "application/x-msi", Confidence = "Medium", Reason = "ole2:msi-cfbf;sector-chains-partial" };
                if (completeFlatDirectory && rootClassId == Guid.Empty && IsThumbnailCacheDirectory(names))
                    return new ContentTypeDetectionResult { Extension = "thumbcache", MimeType = Signatures.WindowsThumbnailCacheMime, Confidence = "Medium", Reason = "ole2:thumbnail-cache-directory;stream-data-not-validated" };
            }
        } catch { }
        return null;
    }

    internal static bool TryGetOleDirectoryNames(Stream stream, out List<string> names)
        => TryGetOleDirectoryNames(stream, out names, out _, out _);

    private static bool IsThumbnailCacheDirectory(List<string> names)
    {
        bool hasCatalog = names.Contains("Catalog", StringComparer.OrdinalIgnoreCase);
        bool hasThumbnail = false;
        foreach (string name in names.Skip(1)) // The first entry is the root storage.
        {
            if (name.Equals("Catalog", StringComparison.OrdinalIgnoreCase) || name[0] is >= '\u0001' and <= '\u0005') continue;

            int separator = name.IndexOf('_');
            bool legacy = hasCatalog && name.Length <= 6 && name.All(c => c is >= '0' and <= '9');
            bool modern = separator is >= 1 and <= 5 && name.Length - separator is >= 2 and <= 17 &&
                name.Take(separator).All(c => c is >= '0' and <= '9') &&
                name.Skip(separator + 1).All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F');
            if (!legacy && !modern) return false;
            hasThumbnail = true;
        }
        return hasThumbnail;
    }

    private static bool TryGetOleDirectoryNames(Stream stream, out List<string> names, out Guid? rootClassId, out bool completeFlatDirectory)
    {
        names = new List<string>();
        rootClassId = null;
        completeFlatDirectory = false;
        long save = stream.CanSeek ? stream.Position : 0;
        try {
            if (!stream.CanSeek) return false;
            stream.Seek(0, SeekOrigin.Begin);
            var hdr = new byte[512];
            if (ReadAvailable(stream, hdr, 0, hdr.Length) != hdr.Length) return false;
            // Signature
            byte[] sig = new byte[] { 0xD0,0xCF,0x11,0xE0,0xA1,0xB1,0x1A,0xE1 };
            for (int i = 0; i < 8; i++) if (hdr[i] != sig[i]) return false;
            int secShift = hdr[0x1E] | (hdr[0x1F] << 8);
            // CFBF permits only 512-byte (v3) and 4096-byte (v4) sectors.
            if (secShift is not (9 or 12)) return false;
            int sectorSize = 1 << secShift;
            int dirStartSid = BitConverter.ToInt32(hdr, 0x30);
            int fatCount = BitConverter.ToInt32(hdr, 0x2C);
            int readBudget = Math.Max(512, OperationSettings.DetectionReadBudgetBytes);
            if (dirStartSid < 0 || fatCount <= 0 || readBudget < hdr.Length + sectorSize) return false;
            // Keep space for the first directory sector even when the file has a large FAT.
            int maxFatSectorsByBudget = (readBudget - hdr.Length - sectorSize) / sectorSize;
            // Read FAT sector SIDs from DIFAT in header (109 entries)
            var fatSids = new List<int>();
            for (int i = 0; i < 109; i++)
            {
                int sid = BitConverter.ToInt32(hdr, 0x4C + i*4);
                if (sid >= 0 && fatSids.Count < fatCount && fatSids.Count < maxFatSectorsByBudget) fatSids.Add(sid);
            }
            // Build FAT table
            var fat = new List<int>(Math.Min(fatSids.Count * (sectorSize / 4), readBudget / 4));
            int bytesRead = 512;
            foreach (var sid in fatSids)
            {
                if (bytesRead > readBudget - 2 * sectorSize) break;
                long off = ((long)sid + 1) * sectorSize;
                if (off < 0 || off + sectorSize > stream.Length) continue;
                stream.Seek(off, SeekOrigin.Begin);
                var sec = new byte[sectorSize];
                int rn = ReadAvailable(stream, sec, 0, sec.Length);
                if (rn != sec.Length) break;
                bytesRead += rn;
                // Each FAT sector contains 32-bit entries
                for (int p = 0; p + 4 <= sec.Length; p += 4)
                    fat.Add(BitConverter.ToInt32(sec, p));
            }
            // The header locates the first directory sector even when the bounded FAT does not cover it.
            int cur = dirStartSid;
            int maxSectors = Math.Min(64, (readBudget - bytesRead) / sectorSize);
            var visited = new HashSet<int>();
            bool containsOnlyRootAndStreams = true;
            while (cur >= 0 && visited.Count < maxSectors && visited.Add(cur))
            {
                long off = ((long)cur + 1) * sectorSize;
                if (off < 0 || off + sectorSize > stream.Length) break;
                stream.Seek(off, SeekOrigin.Begin);
                var dirSec = new byte[sectorSize];
                if (ReadAvailable(stream, dirSec, 0, dirSec.Length) != dirSec.Length) break;
                // Parse 128-byte directory entries
                for (int p = 0; p + 128 <= dirSec.Length; p += 128)
                {
                    int nameLen = dirSec[p + 0x40] | (dirSec[p + 0x41] << 8); // bytes
                    byte objectType = dirSec[p + 0x42];
                    if (objectType is not (0 or 2) && !(objectType == 5 && cur == dirStartSid && p == 0))
                        containsOnlyRootAndStreams = false;
                    if (objectType is 1 or 2 or 5 && nameLen >= 2 && nameLen <= 64 && (nameLen & 1) == 0 &&
                        dirSec[p + nameLen - 2] == 0 && dirSec[p + nameLen - 1] == 0)
                    {
                        int bytes = nameLen - 2; // exclude terminating null
                        if (bytes > 0 && bytes <= 128)
                        {
                            try {
                                string nm = Encoding.Unicode.GetString(dirSec, p, bytes);
                                if (!string.IsNullOrWhiteSpace(nm)) names.Add(nm);
                                if (objectType == 5 && cur == dirStartSid && p == 0 && nm == "Root Entry")
                                {
                                    var classId = new byte[16];
                                    Buffer.BlockCopy(dirSec, 0x50, classId, 0, classId.Length);
                                    rootClassId = new Guid(classId);
                                }
                            } catch { }
                        }
                    }
                }
                if (cur >= fat.Count) break;
                cur = fat[cur];
            }
            completeFlatDirectory = cur == -2 && rootClassId.HasValue && containsOnlyRootAndStreams;
            return names.Count > 0;
        } catch { return false; }
        finally { if (stream.CanSeek) stream.Seek(save, SeekOrigin.Begin); }
    }

}
