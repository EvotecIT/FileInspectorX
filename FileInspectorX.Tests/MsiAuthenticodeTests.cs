using System.Runtime.InteropServices;
using System.Text;
using Xunit;

namespace FileInspectorX.Tests;

public class MsiAuthenticodeTests
{
    [Fact]
    public void Analyze_ReportsUntrustedSignerSeparatelyFromPackageManufacturer()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return;
        var path = FixturePath();
        var result = FileInspector.Analyze(path, Options());

        Assert.Equal("msi", result.Detection?.Extension);
        Assert.Equal("Fixture Manufacturer", result.Installer?.Manufacturer);
        var signature = Assert.IsType<AuthenticodeInfo>(result.Authenticode);
        Assert.True(signature.Present);
        Assert.Equal(false, signature.IsTrustedWindowsPolicy);
        Assert.Equal("MSI Fixture Publisher", signature.SignerSubjectCN);
        Assert.Equal("Fixture, Co.", signature.SignerSubjectO);
        Assert.Equal("1926ACE125609D86105F9D82483DB2D83B5781ED", signature.SignerThumbprint);
        Assert.Contains("Sig.WinTrustInvalid", result.Assessment!.Codes);
        Assert.DoesNotContain("Sig.VendorUnknown", result.Assessment.Codes);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Analyze_ReportsModifiedSignedMsiAsInvalid(bool modifySignature)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return;
        var bytes = File.ReadAllBytes(FixturePath());
        // Change either signed package data or the PKCS#7 SignedData content type.
        byte[] original = modifySignature
            ? new byte[] { 6, 9, 42, 134, 72, 134, 247, 13, 1, 7, 2 }
            : Encoding.ASCII.GetBytes("Fixture Manufacturer");
        var offset = bytes.AsSpan().IndexOf(original.AsSpan());
        Assert.True(offset >= 0);
        bytes[offset + original.Length - 1] = 0x7F;
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".msi");
        try
        {
            File.WriteAllBytes(path, bytes);
            var options = Options();
            if (modifySignature)
                options.Settings = options.Settings! with { DetectionReadBudgetBytes = 512 };
            var result = FileInspector.Analyze(path, options);
            var signature = Assert.IsType<AuthenticodeInfo>(result.Authenticode);
            Assert.True(signature.Present);
            Assert.Equal(false, signature.IsTrustedWindowsPolicy);
            if (!modifySignature) Assert.Equal(false, signature.FileHashMatches);
            Assert.Contains("Sig.WinTrustInvalid", result.Assessment!.Codes);
            Assert.DoesNotContain("Sig.Absent", result.Assessment.Codes);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Analyze_ClassifiesMsiFromReadableDatabaseWhenDetectionBudgetIsTooSmall()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return;
        var options = Options();
        options.IncludeAuthenticode = false;
        options.Settings = options.Settings! with { DetectionReadBudgetBytes = 512 };
        var result = FileInspector.Analyze(FixturePath(), options);

        Assert.Equal("msi", result.Detection?.Extension);
        Assert.Contains("msi:installer-database", result.Detection?.Reason);
        Assert.Equal(ContentKind.Package, result.Kind);
        Assert.True(result.Detection?.IsDangerous);
        Assert.True(result.DetectionIsDangerous);
        Assert.Equal("Fixture Manufacturer", result.Installer?.Manufacturer);
    }

    private static string FixturePath() =>
        Path.Combine(AppContext.BaseDirectory, "Fixtures", "installers", "signed-metadata.msi");

    private static FileInspector.DetectionOptions Options() => new()
    {
        IncludeInstaller = true,
        IncludeAuthenticode = true,
        OfflineCertificateValidation = true,
        IncludeAssessment = true,
        IncludePermissions = false,
        Settings = InspectionSettings.CaptureDefaults() with { VerifyAuthenticodeWithWinTrust = true }
    };
}
