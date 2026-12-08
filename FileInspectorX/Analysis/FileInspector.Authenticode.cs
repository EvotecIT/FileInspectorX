using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FileInspectorX;

/// <summary>
/// Authenticode parsing and best‑effort verification helpers (envelope, chain, optional file digest recomputation).
/// </summary>
public static partial class FileInspector
{
    private static void TryPopulateAuthenticode(InspectionInput input, FileAnalysis res, DetectionOptions? options)
    {
        var path = input.Name;
        res.Authenticode = null;
        try {
            if (!PeReader.TryReadPe(input, out var pe) || pe.SecuritySize == 0 || pe.SecurityOffset == 0) return;
            var ai = new AuthenticodeInfo { Present = true, VerificationNote = "Envelope + chain only; file hash not recomputed." };
            res.Flags |= ContentFlags.PeHasAuthenticode;

#if NET8_0_OR_GREATER || NET472
            try {
                using var fs = input.OpenRead();
                fs.Seek((long)pe.SecurityOffset, SeekOrigin.Begin);
                using var br = new BinaryReader(fs);
                uint wclen = br.ReadUInt32();
                ushort wcrev = br.ReadUInt16();
                ushort wctype = br.ReadUInt16();
                int pkcsLen = (int)Math.Max(0, wclen - 8);
                var pkcs = br.ReadBytes(Math.Min(pkcsLen, (int)(pe.SecuritySize - 8)));

                // Parse PKCS#7 SignedData
                var cms = new System.Security.Cryptography.Pkcs.SignedCms();
                cms.Decode(pkcs);
                ai.DigestAlgorithm = cms.SignerInfos.Count > 0 ? cms.SignerInfos[0].DigestAlgorithm?.FriendlyName : null;

                // Envelope signature check (cryptographic only)
                bool sigOk;
                try { cms.CheckSignature(true); sigOk = true; } catch { sigOk = false; }
                ai.EnvelopeSignatureValid = sigOk;

                // Extract signer cert
                var signer = cms.SignerInfos.Count > 0 ? cms.SignerInfos[0] : null;
                var cert = signer?.Certificate;
                if (cert != null) {
                    ai.SignerSubject = cert.Subject;
                    ai.SignerIssuer = cert.Issuer;
                    FillCertFields(cert, ai);
                    ai.NotBefore = cert.NotBefore; ai.NotAfter = cert.NotAfter;
                    ai.SignerThumbprint = cert.Thumbprint;
                    ai.SignerSerialHex = cert.SerialNumber;
                    ai.SignatureAlgorithm = cert.SignatureAlgorithm?.FriendlyName;


                    try { ai.IsSelfSigned = string.Equals(cert.Subject, cert.Issuer, StringComparison.OrdinalIgnoreCase); } catch { }
                }

                // File digest (cross-platform recomputation)
                try {
                    if (cms.ContentInfo?.Content != null && cms.ContentInfo.Content.Length > 0) {
                        if (TryGetAuthenticodeContentDigest(cms.ContentInfo.Content, out var fileDigestOid, out var fileDigestBytes)) {
                            ai.FileDigestAlgorithmOid = fileDigestOid;
                            ai.FileDigestAlgorithm = OidToFriendly(fileDigestOid);
                            var recomputed = ComputePeImageDigest(input, pe, fileDigestOid);
                            if (recomputed != null) ai.FileHashMatches = ByteEquals(recomputed, fileDigestBytes);
                        }
                    }
                } catch { }

                // Timestamp: an RFC 3161 token (current signing tools) or a legacy countersignature.
                // Only a timestamp whose signature covers this signer's signature may date the signing certificate.
                DateTimeOffset? verifiedSigningTime = null;
#if NET8_0_OR_GREATER
                try {
                    if (signer != null && TryReadRfc3161Timestamp(signer, options, out var timestamp, out var tsaCertificate, out var timestampVerified)) {
                        res.Flags |= ContentFlags.PeAuthenticodeHasTimestamp;
                        ai.TimestampPresent = true;
                        ai.TimestampTime = timestamp;
                        if (tsaCertificate != null) {
                            ai.TimestampAuthority = tsaCertificate.Subject;
                            try { ai.TimestampAuthorityCN = tsaCertificate.GetNameInfo(X509NameType.SimpleName, false); } catch { }
                        }
                        if (timestampVerified) verifiedSigningTime = timestamp;
                    }
                } catch { }
#endif
                // A legacy countersignature also stands in for an RFC 3161 token that could not be verified.
                try {
                    if (verifiedSigningTime == null && signer != null && signer.CounterSignerInfos != null && signer.CounterSignerInfos.Count > 0) {
                        var tsa = signer.CounterSignerInfos[0];
                        DateTimeOffset? counterSignedTime = null;
                        foreach (var ua in tsa.SignedAttributes) {
                            if (ua.Oid?.Value == "1.2.840.113549.1.9.5" && ua.Values.Count > 0) {
                                if (ua.Values[0] is System.Security.Cryptography.AsnEncodedData ad) {
                                    try {
                                        var sts = new System.Security.Cryptography.Pkcs.Pkcs9SigningTime();
                                        sts.CopyFrom(ad);
                                        counterSignedTime = new DateTimeOffset(sts.SigningTime);
                                    } catch { }
                                }
                            }
                        }
                        bool counterSignatureValid = false;
                        try {
                            tsa.CheckSignature(true);
                            counterSignatureValid = counterSignedTime.HasValue && IsTrustedTimestampAuthority(tsa.Certificate, cms.Certificates, counterSignedTime.Value, options);
                        } catch { }
                        if (ai.TimestampPresent != true || counterSignatureValid) {
                            res.Flags |= ContentFlags.PeAuthenticodeHasTimestamp;
                            ai.TimestampPresent = true;
                            ai.TimestampTime = counterSignedTime;
                            ai.TimestampAuthority = tsa.Certificate?.Subject;
                            ai.TimestampAuthorityCN = null;
                            try { ai.TimestampAuthorityCN = tsa.Certificate != null ? tsa.Certificate.GetNameInfo(System.Security.Cryptography.X509Certificates.X509NameType.SimpleName, false) : null; } catch { }
                        }
                        if (counterSignatureValid) verifiedSigningTime = counterSignedTime;
                    }
                } catch { }

                // An expired signing certificate is still valid for code timestamped while it was current, unless it
                // carries the Lifetime Signing usage, which limits its signatures to the certificate's own lifetime.
                if (cert != null) {
                    if (HasLifetimeSigningUsage(cert)) verifiedSigningTime = null;
                    ai.ChainValid = TryBuildCertificateChain(cert, options, res, out _, cms.Certificates, verifiedSigningTime);
                    if (ai.ChainValid == true) res.Flags |= ContentFlags.PeAuthenticodeChainValid;
                }
            } catch { }
#endif
            res.Authenticode = ai;
        } catch { }
    }

#if NET8_0_OR_GREATER
    // RFC 3161 timestamp token stored as an unsigned attribute of the Authenticode signer. It counts as verified when the
    // token's own signature is valid, its message imprint is the hash of this signer's signature, and its signer is a
    // trusted time-stamping authority.
    private static bool TryReadRfc3161Timestamp(System.Security.Cryptography.Pkcs.SignerInfo signer, DetectionOptions? options, out DateTimeOffset timestamp,
        out X509Certificate2? tsaCertificate, out bool verified)
    {
        timestamp = default; tsaCertificate = null; verified = false;
        foreach (var attribute in signer.UnsignedAttributes)
        {
            if (attribute.Oid?.Value != "1.3.6.1.4.1.311.3.3.1" || attribute.Values.Count == 0) continue;
            var token = new System.Security.Cryptography.Pkcs.SignedCms();
            token.Decode(attribute.Values[0].RawData);
            if (!System.Security.Cryptography.Pkcs.Rfc3161TimestampTokenInfo.TryDecode(token.ContentInfo.Content, out var info, out _)) return false;
            timestamp = info.Timestamp;
            tsaCertificate = token.SignerInfos.Count > 0 ? token.SignerInfos[0].Certificate : null;
            var hashName = info.HashAlgorithmId.Value switch
            {
                "1.3.14.3.2.26" => HashAlgorithmName.SHA1,
                "2.16.840.1.101.3.4.2.1" => HashAlgorithmName.SHA256,
                "2.16.840.1.101.3.4.2.2" => HashAlgorithmName.SHA384,
                "2.16.840.1.101.3.4.2.3" => HashAlgorithmName.SHA512,
                _ => default
            };
            if (hashName == default) return true;
            try
            {
                token.CheckSignature(true);
                using var hash = IncrementalHash.CreateHash(hashName);
                hash.AppendData(signer.GetSignature());
                verified = hash.GetHashAndReset().AsSpan().SequenceEqual(info.GetMessageHash().Span)
                    && IsTrustedTimestampAuthority(tsaCertificate, token.Certificates, timestamp, options);
            }
            catch (CryptographicException) { }
            return true;
        }
        return false;
    }
#endif

    internal static bool HasLifetimeSigningUsage(X509Certificate2 certificate)
    {
        try
        {
            foreach (var extension in certificate.Extensions)
                if (extension is X509EnhancedKeyUsageExtension usage)
                    foreach (var oid in usage.EnhancedKeyUsages)
                        if (oid.Value == "1.3.6.1.4.1.311.10.3.13") return true;
        }
        catch (System.Security.Cryptography.CryptographicException) { }
        return false;
    }

    private static void FillCertFields(X509Certificate2 certificate, AuthenticodeInfo info)
    {
        (info.SignerSubjectCN, info.SignerSubjectO) = ReadCertificateNames(certificate.SubjectName);
        (info.IssuerCN, info.IssuerO) = ReadCertificateNames(certificate.IssuerName);

        try
        {
            if (certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault() is not { } usage) return;
            var names = usage.EnhancedKeyUsages.Cast<Oid>()
                .Select(oid => string.IsNullOrWhiteSpace(oid.FriendlyName) ? oid.Value : oid.FriendlyName)
                .Where(name => !string.IsNullOrWhiteSpace(name))
                .Select(name => name!)
                .ToList();
            if (names.Count > 0) info.EnhancedKeyUsages = names;
        }
        catch (CryptographicException)
        {
            // A malformed usage extension does not invalidate the other signer evidence.
        }
    }

    private static (string? CommonName, string? Organization) ReadCertificateNames(X500DistinguishedName distinguishedName)
    {
        string? commonName = null;
        string? organization = null;
        try
        {
            var names = new AsnReader(distinguishedName.RawData, AsnEncodingRules.DER).ReadSequence();
            while (names.HasData)
            {
                var set = names.ReadSetOf();
                while (set.HasData)
                {
                    var attribute = set.ReadSequence();
                    var oid = attribute.ReadObjectIdentifier();
                    var tag = attribute.PeekTag();
                    if (tag.TagClass != TagClass.Universal || tag.TagValue is not (12 or 19 or 20 or 30)) continue;
                    if (oid == "2.5.4.3") commonName = attribute.ReadCharacterString((UniversalTagNumber)tag.TagValue);
                    else if (oid == "2.5.4.10") organization = attribute.ReadCharacterString((UniversalTagNumber)tag.TagValue);
                }
            }
        }
        catch (AsnContentException)
        {
            // A malformed name cannot provide a reliable publisher identity.
            return (null, null);
        }
        return (commonName, organization);
    }

    private static bool TryGetAuthenticodeContentDigest(byte[] content, out string oid, out byte[] digest)
    {
        oid = string.Empty; digest = Array.Empty<byte>();
        try {
            var reader = new System.Formats.Asn1.AsnReader(new ReadOnlyMemory<byte>(content), System.Formats.Asn1.AsnEncodingRules.BER);
            var seq = reader.ReadSequence();
            // data: SpcAttributeTypeAndOptionalValue (skip)
            seq.ReadEncodedValue();
            // messageDigest: DigestInfo
            var di = seq.ReadSequence();
            var alg = di.ReadSequence();
            oid = alg.ReadObjectIdentifier();
            if (alg.HasData) alg.ReadEncodedValue(); // parameters (ignored)
            digest = di.ReadOctetString();
            di.ThrowIfNotEmpty();
            seq.ThrowIfNotEmpty();
            reader.ThrowIfNotEmpty();
            return !string.IsNullOrEmpty(oid) && digest.Length > 0;
        } catch { return false; }
    }

    private static byte[]? ComputePeImageDigest(InspectionInput input, PeInfo pe, string digestOid)
    {
        var path = input.Name;
        try {
            using var algo = CreateHashAlgorithm(digestOid);
            if (algo == null) return null;
            using var fs = input.OpenRead();
            long fileLen = fs.Length;
            long certOff = pe.SecurityOffset;
            long certEnd = certOff + pe.SecuritySize;
            if (certOff <= 0 || certEnd <= certOff || certEnd > fileLen) { certOff = fileLen; certEnd = fileLen; }
            long csumOff = pe.ChecksumFileOffset;
            // Hash from 0..csumOff
            HashRange(fs, algo, 0, Math.Max(0, csumOff));
            // Hash 4 zero bytes for checksum
            algo.TransformBlock(new byte[4], 0, 4, null, 0);
            // Hash from csumOff+4 up to certOff
            HashRange(fs, algo, csumOff + 4, Math.Max(0, certOff - (csumOff + 4)));
            // Skip certificate table and hash any trailing bytes
            if (certEnd < fileLen) HashRange(fs, algo, certEnd, fileLen - certEnd);
            algo.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
            return algo.Hash;
        } catch { return null; }
    }

    private static void HashRange(Stream fs, System.Security.Cryptography.HashAlgorithm algo, long start, long length)
    {
        if (length <= 0) return;
        fs.Seek(start, SeekOrigin.Begin);
        var buf = new byte[64 * 1024];
        long remaining = length;
        while (remaining > 0) {
            int toRead = (int)Math.Min(buf.Length, remaining);
            int n = fs.Read(buf, 0, toRead);
            if (n <= 0) break;
            algo.TransformBlock(buf, 0, n, null, 0);
            remaining -= n;
        }
    }

    private static System.Security.Cryptography.HashAlgorithm? CreateHashAlgorithm(string oid)
    {
        try {
            return oid switch {
                "1.3.14.3.2.26" => System.Security.Cryptography.SHA1.Create(),
                "2.16.840.1.101.3.4.2.1" => System.Security.Cryptography.SHA256.Create(),
                "2.16.840.1.101.3.4.2.2" => System.Security.Cryptography.SHA384.Create(),
                "2.16.840.1.101.3.4.2.3" => System.Security.Cryptography.SHA512.Create(),
                _ => System.Security.Cryptography.SHA256.Create(),
            };
        } catch { return null; }
    }

    private static string OidToFriendly(string oid) => oid switch {
        "1.3.14.3.2.26" => "SHA1",
        "2.16.840.1.101.3.4.2.1" => "SHA256",
        "2.16.840.1.101.3.4.2.2" => "SHA384",
        "2.16.840.1.101.3.4.2.3" => "SHA512",
        _ => oid
    };

    private static bool ByteEquals(byte[] a, byte[] b)
    {
        if (a == null || b == null || a.Length != b.Length) return false;
        int acc = 0; for (int i = 0; i < a.Length; i++) acc |= a[i] ^ b[i];
        return acc == 0;
    }
}
