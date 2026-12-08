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

    [Theory]
    [InlineData("Q4-report.pdf.exe")]
    [InlineData("Invoice.Pdf.exe")]
    [InlineData("statement.rtf.exe")]
    [InlineData("message.eml.exe")]
    public void Inspect_ExecutableBehindDocumentExtension_IsNotAllowed(string name)
    {
        var directory = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "FileInspectorX-" + Guid.NewGuid().ToString("N")));
        var path = Path.Combine(directory.FullName, name);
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

    // The declared name describes the root file only; other files keep their own names.
    [Fact]
    public void AnalyzeDirectory_DeclaredFileName_DoesNotRenameEachFile()
    {
        var directory = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "FileInspectorX-" + Guid.NewGuid().ToString("N")));
        try
        {
            File.WriteAllBytes(Path.Combine(directory.FullName, "invoice.pdf.exe"), TestHelpers.CreateMinimalPe());

            var analysis = Assert.Single(FileInspector.AnalyzeDirectory(directory.FullName, options: new FileInspector.DetectionOptions { DeclaredFileName = "package.zip" }));

            Assert.True(analysis.NameIssues.HasFlag(NameIssues.DoubleExtension));
        }
        finally
        {
            try { directory.Delete(true); } catch { }
        }
    }

#if NET8_0_OR_GREATER
    [Fact]
    public async Task AnalyzeFilesAsync_DeclaredFileName_DoesNotRenameEachFile()
    {
        var directory = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "FileInspectorX-" + Guid.NewGuid().ToString("N")));
        try
        {
            var path = Path.Combine(directory.FullName, "invoice.pdf.exe");
            File.WriteAllBytes(path, TestHelpers.CreateMinimalPe());

            var results = new List<FileAnalysis>();
            await foreach (var item in FileInspector.AnalyzeFilesAsync(new[] { path }, new FileInspector.DetectionOptions { DeclaredFileName = "package.zip" }))
                results.Add(item);

            Assert.True(Assert.Single(results).NameIssues.HasFlag(NameIssues.DoubleExtension));
        }
        finally
        {
            try { directory.Delete(true); } catch { }
        }
    }
#endif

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
