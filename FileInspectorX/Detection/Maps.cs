namespace FileInspectorX;

/// <summary>
/// Built-in, dependency-free helper maps used by FileInspector and consumers.
/// Keep policy-light: these are conveniences, not enforcement.
/// </summary>
public static class MimeMaps {
    /// <summary>
    /// Default map from file extension (without dot) to MIME type. Case‑insensitive keys.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, string> Default = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) {
        ["png"] = "image/png",
        ["jpg"] = "image/jpeg",
        ["jpeg"] = "image/jpeg",
        ["jpe"] = "image/jpeg",
        ["jfif"] = "image/jpeg",
        ["gif"] = "image/gif",
        ["bmp"] = "image/bmp",
        ["webp"] = "image/webp",
        ["tif"] = "image/tiff",
        ["tiff"] = "image/tiff",
        ["exr"] = "image/x-exr",
        ["psd"] = "image/vnd.adobe.photoshop",
        ["psb"] = "image/vnd.adobe.photoshop",
        ["jp2"] = "image/jp2",
        ["jpx"] = "image/jpx",
        ["jpm"] = "image/jpm",
        ["mj2"] = "video/mj2",

        ["pdf"] = "application/pdf",
        ["zip"] = "application/zip",
        ["gz"] = "application/gzip",
        ["gzip"] = "application/gzip",
        ["7z"] = "application/x-7z-compressed",
        ["rar"] = "application/vnd.rar",
        ["tar"] = "application/x-tar",
        ["sqlite"] = "application/vnd.sqlite3",
        ["sqlite3"] = "application/vnd.sqlite3",
        ["ole2"] = "application/x-ole-storage",
        ["thumbcache"] = Signatures.WindowsThumbnailCacheMime,
        ["appledouble"] = "application/applefile",
        ["ds_store"] = "application/x-apple-ds-store",
        ["h5"] = "application/x-hdf5",
        ["hdf5"] = "application/x-hdf5",
        ["nc"] = "application/x-netcdf",
        ["class"] = "application/java-vm",
        ["dex"] = "application/vnd.android.dex",
        ["lnk"] = "application/x-ms-shortcut",
        ["ttf"] = "font/ttf",
        ["otf"] = "font/otf",
        ["woff"] = "font/woff",
        ["woff2"] = "font/woff2",
        ["ttc"] = "font/collection",
        ["otc"] = "font/collection",
        ["docx"] = "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ["xlsx"] = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ["pptx"] = "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        ["ps1"] = "text/x-powershell",
        ["vbs"] = "text/vbscript",
        ["psm1"] = "text/x-powershell",
        ["psd1"] = "text/x-powershell",
        ["py"] = "text/x-python",
        ["rb"] = "text/x-ruby",
        ["lua"] = "text/x-lua",
        ["md"] = "text/markdown",
        ["cfg"] = "text/plain",
        ["conf"] = "text/plain",
        ["sh"] = "text/x-shellscript",
        ["bash"] = "text/x-shellscript",
        ["zsh"] = "text/x-shellscript",
        ["bat"] = "text/x-batch",
        ["cmd"] = "text/x-batch",
        ["doc"] = "application/msword",
        ["xls"] = "application/vnd.ms-excel",
        ["ppt"] = "application/vnd.ms-powerpoint",
        ["epub"] = "application/epub+zip",
        ["jar"] = "application/java-archive",
        ["apk"] = "application/vnd.android.package-archive",
        ["ipa"] = "application/zip",
        ["vsix"] = "application/zip",
        ["xap"] = "application/x-silverlight-app",
        ["kmz"] = "application/vnd.google-earth.kmz",
        ["odt"] = "application/vnd.oasis.opendocument.text",
        ["ods"] = "application/vnd.oasis.opendocument.spreadsheet",
        ["odp"] = "application/vnd.oasis.opendocument.presentation",
        ["odg"] = "application/vnd.oasis.opendocument.graphics",
        ["parquet"] = "application/vnd.apache.parquet",
        ["arrow"] = "application/vnd.apache.arrow.file",
        ["deb"] = "application/vnd.debian.binary-package",
        ["vhd"] = "application/x-vhd",
        ["vhdx"] = "application/x-vhdx",
        ["pcap"] = "application/vnd.tcpdump.pcap",
        ["pcapng"] = "application/x-pcapng",
        ["flac"] = "audio/flac",
        ["wasm"] = "application/wasm",
        ["rpm"] = "application/x-rpm",
        ["qcow2"] = "application/x-qemu-disk",
        ["mid"] = "audio/midi",
        ["midi"] = "audio/midi",
        ["dds"] = "image/vnd-ms.dds",
        ["qoi"] = "image/qoi",
        ["dcm"] = "application/dicom",
        ["pst"] = "application/vnd.ms-outlook",
        ["ost"] = "application/vnd.ms-outlook",
        ["ndb"] = "application/vnd.ms-outlook",
        ["mkv"] = "video/x-matroska",
        ["mka"] = "audio/x-matroska",
        ["mks"] = "application/x-matroska",
        ["mk3d"] = "video/x-matroska-3d",
        ["matroska"] = "application/x-matroska",
        ["webm"] = "application/webm",
        ["avif"] = "image/avif",
        ["mov"] = "video/quicktime",
        ["isobmff"] = "application/octet-stream",
        ["bz2"] = "application/x-bzip2",
        ["xz"] = "application/x-xz",
        ["zst"] = "application/zstd",
        ["ico"] = "image/x-icon",
        ["cur"] = "image/x-win-bitmap",
        ["crx"] = "application/x-chrome-extension",
        ["glb"] = "model/gltf-binary",
        ["gltf"] = "model/gltf+json",
        ["elf"] = "application/x-elf",
        ["macho"] = "application/x-mach-binary",
        ["dmp"] = "application/vnd.microsoft.minidump",
        ["hive"] = "application/x-windows-registry-hive",
        ["evtx"] = "application/vnd.ms-windows.evtx",
        ["edb"] = "application/x-ese-database",
        ["kdbx"] = "application/x-keepass-kdbx",
        ["txlic"] = "application/octet-stream",
        ["gxlic"] = "application/octet-stream",
        ["msu"] = "application/vnd.ms-cab-compressed",
        ["cab"] = "application/vnd.ms-cab-compressed",
        ["iso"] = "application/x-iso9660-image",
        ["udf"] = "application/udf",
        ["dmg"] = "application/x-apple-diskimage",
        ["ogg"] = "application/ogg",

        ["mp4"] = "video/mp4",
        ["m4a"] = "audio/mp4",
        ["m4b"] = "audio/mp4",
        ["3gp"] = "video/3gpp",
        ["avi"] = "video/x-msvideo",
        ["wav"] = "audio/wav",
        ["mp3"] = "audio/mpeg",
        ["heic"] = "image/heic",
        ["heif"] = "image/heif",

        ["json"] = "application/json",
        ["ndjson"] = "application/x-ndjson",
        ["jsonl"] = "application/x-ndjson",
        ["xml"] = "application/xml",
        ["rdf"] = Signatures.RdfXmlMime,
        ["html"] = "text/html",
        ["toml"] = "application/toml",
        ["csv"] = "text/csv",
        ["tsv"] = "text/tab-separated-values",
        ["txt"] = "text/plain",
        ["log"] = "text/plain",
        ["qp"] = "message/quoted-printable",
        ["mbox"] = "application/mbox",
        ["ini"] = "text/plain",
        ["inf"] = "text/plain",
        ["admx"] = "application/xml",
        ["adml"] = "application/xml",
        ["pol"] = "application/x-group-policy-registry-pol",
        ["etl"] = "application/octet-stream"
    };

    /// <summary>
    /// Looks up a MIME type by file extension.
    /// </summary>
    /// <param name="extension">Extension with or without leading dot (e.g., ".pdf" or "pdf").</param>
    /// <param name="mime">The resolved MIME type when found.</param>
    /// <returns>True when the extension is mapped; otherwise false.</returns>
    public static bool TryGetByExtension(string? extension, out string? mime) {
        mime = null;
        if (string.IsNullOrWhiteSpace(extension)) return false;
        var key = extension!.Trim().TrimStart('.');
        if (Default.TryGetValue(key, out mime)) return true;
        return ExtraMime.Crypto.TryGetValue(key, out mime);
    }
}

// Extend default MIME mappings for security/crypto-related files and PGP
internal static class ExtraMime
{
    static ExtraMime()
    {
        // Merge additional mappings into MimeMaps.Default via reflection if needed elsewhere
    }
    /// <summary>
    /// Returns additional MIME type defaults for common crypto files.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, string> Crypto = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["pem"] = "application/x-pem-file",
        ["crt"] = "application/pkix-cert",
        ["cer"] = "application/pkix-cert",
        ["csr"] = "application/pkcs10",
        ["key"] = "application/x-pem-key",
        ["pub"] = "application/x-pem-key",
        ["p7b"] = "application/pkcs7-mime",
        ["spc"] = "application/x-pkcs7-certificates",
        ["p7s"] = "application/pkcs7-signature",
        ["p12"] = "application/x-pkcs12",
        ["pfx"] = "application/x-pkcs12",
        ["asc"] = "application/pgp", // generic ASCII‑armored PGP
        ["pgp"] = "application/pgp-encrypted",
        ["gpg"] = "application/pgp-encrypted"
    };
}

/// <summary>
/// Convenience set of commonly risky executable/script extensions; not a policy, used only for hints.
/// </summary>
public static class DangerousExtensions {
    /// <summary>
    /// A convenience set of commonly risky executable/script extensions. Case‑insensitive.
    /// </summary>
    public static readonly ISet<string> Default = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "exe", "dll", "sys", "msi", "msp", "cpl", "scr", "pif", "com",
        "bat", "cmd", "ps1", "psm1", "psd1", "vbs", "vbe", "js", "jse", "mjs", "cjs", "wsf", "wsh",
        "sh", "bash", "zsh", "ksh", "py", "pyw", "rb", "pl", "lua",
        "reg", "hta", "lnk", "chm", "swf",
        "class", "dex", "wasm", "elf", "macho", "jar", "apk", "ipa", "crx", "deb", "rpm", "appx", "msix", "xap", "vsix"
    };

    /// <summary>
    /// Returns true when the provided extension belongs to the <see cref="Default"/> risky set.
    /// </summary>
    public static bool IsDangerous(string? extension) {
        if (string.IsNullOrWhiteSpace(extension)) return false;
        var key = extension!.Trim().TrimStart('.');
        var custom = OperationSettings.DangerousExtensionsOverride;
        if (custom != null && custom.Count > 0)
        {
            if (OperationSettings.DangerousExtensionsOverrideMode == DangerousExtensionsOverrideMode.Merge)
                return custom.Contains(key) || Default.Contains(key);
            return custom.Contains(key);
        }
        return Default.Contains(key);
    }
}
