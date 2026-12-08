using Xunit;

namespace FileInspectorX.Tests;

public class DoubleExtensionNameTests
{
    // A quarantine copy keeps the content and extension but not the name the file arrived under.
    [Fact]
    public void Inspect_QuarantineCopy_ChecksDeclaredNameAndReadsContentFromPath()
    {
        var directory = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "FileInspectorX-" + Guid.NewGuid().ToString("N")));
        var copy = Path.Combine(directory.FullName, "Q4-report.pdf_" + new string('a', 64) + "_" + Guid.NewGuid().ToString("N") + ".exe");
        try
        {
            File.WriteAllBytes(copy, TestHelpers.CreateMinimalPe());

            var withoutName = FileInspector.Inspect(copy);
            var withName = FileInspector.Inspect(copy, new FileInspector.DetectionOptions { DeclaredFileName = @"\\files\in\Q4-report.pdf.exe" });

            Assert.False(withoutName.NameIssues.HasFlag(NameIssues.DoubleExtension));
            Assert.True(withName.NameIssues.HasFlag(NameIssues.DoubleExtension));
            Assert.Equal(withoutName.DetectedExtension, withName.DetectedExtension);
            Assert.Equal("exe", withName.DetectedExtension);
        }
        finally
        {
            try { directory.Delete(true); } catch { }
        }
    }

    [Fact]
    public void Inspect_ExecutableBehindDocumentExtension_IsNotAllowed()
    {
        var directory = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "FileInspectorX-" + Guid.NewGuid().ToString("N")));
        var path = Path.Combine(directory.FullName, "Q4-report.pdf.exe");
        try
        {
            File.WriteAllBytes(path, TestHelpers.CreateMinimalPe());

            var assessment = FileInspector.Inspect(path).Assessment!;

            Assert.Contains("Name.DisguisedExecutable", assessment.Codes);
            Assert.NotEqual(AssessmentDecision.Allow, assessment.Decision);
        }
        finally
        {
            try { directory.Delete(true); } catch { }
        }
    }

    [Theory]
    [InlineData("report.final.csv")]
    [InlineData("Contoso.Agent.2.4.1.msi")]
    [InlineData("logs.tar.gz")]
    [InlineData("System.Net.Http.Json.dll")]
    [InlineData("DbaClientX.SQLite.dll")]
    public void Analyze_DottedNameWithoutEmbeddedExtension_IsNotDoubleExtension(string name)
    {
        var directory = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "FileInspectorX-" + Guid.NewGuid().ToString("N")));
        var path = Path.Combine(directory.FullName, name);
        try
        {
            File.WriteAllText(path, "a,b\r\n1,2\r\n");

            Assert.False(FileInspector.Analyze(path).NameIssues.HasFlag(NameIssues.DoubleExtension));
        }
        finally
        {
            try { directory.Delete(true); } catch { }
        }
    }
}
