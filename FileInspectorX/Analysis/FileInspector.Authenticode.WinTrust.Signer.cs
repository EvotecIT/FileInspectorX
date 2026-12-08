using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace FileInspectorX;

public static partial class FileInspector
{
    private static bool HasMsiSignatureStream(string path)
    {
        const uint readDenyWrite = 0x20;
        const uint readExclusive = 0x10;
        if (StgOpenStorage(path, IntPtr.Zero, readDenyWrite, IntPtr.Zero, 0, out var storage) != 0 ||
            storage == null) return false;
        try
        {
            int status = storage.OpenStream("\u0005DigitalSignature", IntPtr.Zero, readExclusive, 0, out var stream);
            if (stream == IntPtr.Zero) return false;
            Marshal.Release(stream);
            return status == 0;
        }
        finally { Marshal.ReleaseComObject(storage); }
    }

    private static void PopulateWindowsPackageSigner(IntPtr state, AuthenticodeInfo info)
    {
        if (state == IntPtr.Zero) return;
        IntPtr data = WTHelperProvDataFromStateData(state);
        if (data == IntPtr.Zero) return;

        // Both identities come from the signature Windows inspected, including failed policy checks.
        IntPtr signer = WTHelperGetProvSignerFromChain(data, 0, false, 0);
        using var certificate = ReadProviderCertificate(signer);
        if (certificate == null) return;

        info.Present = true;
        info.SignerSubject = certificate.Subject;
        info.SignerIssuer = certificate.Issuer;
        info.SignerThumbprint = certificate.Thumbprint;
        info.SignerSerialHex = certificate.SerialNumber;
        info.NotBefore = certificate.NotBefore.ToUniversalTime();
        info.NotAfter = certificate.NotAfter.ToUniversalTime();
        info.SignatureAlgorithm = certificate.SignatureAlgorithm?.FriendlyName;
        FillCertFields(certificate, info);

        IntPtr timestampSigner = WTHelperGetProvSignerFromChain(data, 0, true, 0);
        using var timestamp = ReadProviderCertificate(timestampSigner);
        if (timestamp == null) return;

        info.TimestampPresent = true;
        info.TimestampAuthority = timestamp.Subject;
        info.TimestampAuthorityCN = timestamp.GetNameInfo(X509NameType.SimpleName, false);

        var signerState = Marshal.PtrToStructure<ProviderSignerTime>(signer);
        var timestampState = Marshal.PtrToStructure<ProviderSignerTime>(timestampSigner);
        long asOf = ((long)signerState.VerificationTime.dwHighDateTime << 32) |
            (uint)signerState.VerificationTime.dwLowDateTime;
        // A validated countersigner lets the primary signer's verification time represent its timestamp.
        if (info.IsTrustedWindowsPolicy == true && signerState.Error == 0 && timestampState.Error == 0 &&
            asOf > 0 && asOf <= DateTime.MaxValue.ToFileTimeUtc())
        {
            info.TimestampTime = new DateTimeOffset(DateTime.FromFileTimeUtc(asOf));
        }
    }

    private static X509Certificate2? ReadProviderCertificate(IntPtr signer)
    {
        if (signer == IntPtr.Zero) return null;
        IntPtr native = WTHelperGetProvCertFromChain(signer, 0);
        if (native == IntPtr.Zero) return null;
        var certificate = Marshal.PtrToStructure<ProviderCertificatePrefix>(native);
        return certificate.Context == IntPtr.Zero ? null : new X509Certificate2(certificate.Context);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProviderCertificatePrefix
    {
        public uint Size;
        public IntPtr Context;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProviderSignerTime
    {
        public uint Size;
        public System.Runtime.InteropServices.ComTypes.FILETIME VerificationTime;
        public uint ChainCount;
        public IntPtr Chain;
        public uint SignerType;
        public IntPtr Signer;
        public uint Error;
    }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr data, uint signerIndex,
        [MarshalAs(UnmanagedType.Bool)] bool counterSigner, uint counterSignerIndex);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer, uint certificateIndex);

    [ComImport, Guid("0000000B-0000-0000-C000-000000000046")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface ICompoundStorage
    {
        // CreateStream precedes OpenStream in the IStorage vtable.
        [PreserveSig]
        int CreateStream([MarshalAs(UnmanagedType.LPWStr)] string name, uint mode, uint reserved1, uint reserved2, out IntPtr stream);

        [PreserveSig]
        int OpenStream([MarshalAs(UnmanagedType.LPWStr)] string name, IntPtr reserved1, uint mode, uint reserved2, out IntPtr stream);
    }

    [DllImport("ole32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int StgOpenStorage(string path, IntPtr priority, uint mode, IntPtr excluded, uint reserved,
        [MarshalAs(UnmanagedType.Interface)] out ICompoundStorage? storage);
}
