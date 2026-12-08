using Xunit;

namespace FileInspectorX.Tests;

public class DeclaredFileNameTests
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
            Assert.Contains("Name.DoubleExtension", withName.Assessment!.Codes);
            Assert.Equal(withoutName.DetectedExtension, withName.DetectedExtension);
            Assert.Equal("exe", withName.DetectedExtension);
        }
        finally
        {
            try { directory.Delete(true); } catch { }
        }
    }
}
