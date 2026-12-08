using System.Security.Cryptography.X509Certificates;

namespace FileInspectorX;

public static partial class FileInspector
{
    /// <summary>Uses one network policy for certificate, PE and package signer chain checks.</summary>
    private static bool? TryBuildCertificateChain(X509Certificate2 certificate, DetectionOptions? options,
        FileAnalysis analysis, out string? rootSubject,
        X509Certificate2Collection? intermediates = null, DateTimeOffset? verificationTime = null)
    {
        rootSubject = null;
        bool offline = options?.OfflineCertificateValidation == true;
#if !NET5_0_OR_GREATER
        // These target contracts have no supported AIA download-control API. Do not silently
        // perform an online chain build for a caller that explicitly requested offline analysis.
        if (offline)
        {
            analysis.AnalysisComplete = false;
            analysis.AnalysisIssues = MergeAnalysisIssues(analysis.AnalysisIssues,
                new[] { "cert:offline-chain-validation-unavailable" });
            return null;
        }
#endif
        try
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            if (intermediates != null) chain.ChainPolicy.ExtraStore.AddRange(intermediates);
            if (verificationTime.HasValue) chain.ChainPolicy.VerificationTime = verificationTime.Value.LocalDateTime;
#if NET5_0_OR_GREATER
            chain.ChainPolicy.DisableCertificateDownloads = offline;
#endif
            bool trusted = chain.Build(certificate);
            if (trusted && chain.ChainElements.Count > 0)
                rootSubject = chain.ChainElements[chain.ChainElements.Count - 1].Certificate.Subject;
            return trusted;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException and not OperationCanceledException)
        { return null; }
    }

    // A timestamp may date the signing certificate only when its signer chains to a trusted root and is allowed to
    // issue time stamps. Anyone can sign a backdated time with a self-made certificate.
    internal static bool IsTrustedTimestampAuthority(X509Certificate2? certificate, X509Certificate2Collection? intermediates,
        DateTimeOffset time, DetectionOptions? options)
    {
        if (certificate == null) return false;
        bool offline = options?.OfflineCertificateValidation == true;
#if !NET5_0_OR_GREATER
        if (offline) return false;
#endif
        try
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            chain.ChainPolicy.ApplicationPolicy.Add(new System.Security.Cryptography.Oid("1.3.6.1.5.5.7.3.8"));
            if (intermediates != null) chain.ChainPolicy.ExtraStore.AddRange(intermediates);
            chain.ChainPolicy.VerificationTime = time.LocalDateTime;
#if NET5_0_OR_GREATER
            chain.ChainPolicy.DisableCertificateDownloads = offline;
#endif
            return chain.Build(certificate);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException and not OperationCanceledException)
        { return false; }
    }
}
