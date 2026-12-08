using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;

namespace FileInspectorX.Tests;

public class TimestampAuthorityTests
{
    // A backdated time signed with a self-made certificate must not date an expired signing certificate.
    [Fact]
    public void SelfSignedTimeStampingCertificate_IsNotTrusted()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Contoso Time Stamping", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.8") }, true));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddYears(-5), DateTimeOffset.UtcNow.AddYears(5));

        Assert.False(FileInspector.IsTrustedTimestampAuthority(certificate, null, DateTimeOffset.UtcNow.AddYears(-2), options: null));
    }

    // Lifetime Signing limits signatures to the certificate's validity, so a timestamp cannot extend it.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void LifetimeSigningUsage_IsRecognised(bool lifetimeSigning)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Contoso Code Signing", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var usages = new OidCollection { new Oid("1.3.6.1.5.5.7.3.3") };
        if (lifetimeSigning) usages.Add(new Oid("1.3.6.1.4.1.311.10.3.13"));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(usages, false));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddYears(-3), DateTimeOffset.UtcNow.AddYears(-1));

        Assert.Equal(lifetimeSigning, FileInspector.HasLifetimeSigningUsage(certificate));
    }
}
