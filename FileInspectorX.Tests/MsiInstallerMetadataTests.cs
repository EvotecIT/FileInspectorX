using System.Runtime.InteropServices;
using Xunit;

namespace FileInspectorX.Tests;

[Collection(nameof(DetectionSettingsCollection))]
public class MsiInstallerMetadataTests
{
    private static readonly DateTime CreatedUtc = new(2022, 6, 8, 12, 15, 30, DateTimeKind.Utc);
    private static readonly DateTime LastSavedUtc = new(2023, 5, 9, 14, 30, 45, DateTimeKind.Utc);

    [Theory]
    [InlineData("Intel;1033", null, "PerUser")]
    [InlineData("x64;1033", "2", "ContextDependent")]
    [InlineData("Arm64;1033", "1", "PerMachine")]
    public void Analyze_ReadsInstallerPropertiesWithoutChangingPackage(string template, string? allUsers, string scope)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return;
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".msi");
        try
        {
            CreatePackage(path, template, allUsers);
            var original = File.ReadAllBytes(path);
            var options = new FileInspector.DetectionOptions
            {
                IncludeInstaller = true,
                IncludeAuthenticode = false,
                IncludePermissions = false,
                Settings = InspectionSettings.CaptureDefaults() with
                {
                    VerifyAuthenticodeWithWinTrust = true,
                    EnableMsiSummaryInfo = true,
                    EnableMsiCustomActions = true
                }
            };

            var analysis = FileInspector.Analyze(path, options);
            Assert.Equal("msi", analysis.Detection?.Extension);
            Assert.Contains("root-class-id", analysis.Detection?.Reason);
            Assert.NotNull(analysis.Installer);
            Assert.Equal(InstallerKind.Msi, analysis.Installer!.Kind);
            Assert.Equal("Metadata Test " + template, analysis.Installer.Name);
            Assert.Equal("Contoso Caf\u00e9", analysis.Installer.Manufacturer);
            Assert.Equal("7.6.4", analysis.Installer.Version);
            Assert.Equal("7.6.4", analysis.VersionInfo?["ProductVersion"]);
            Assert.Equal("{2D024F6B-4041-460E-BB13-92B340D69A17}", analysis.Installer.ProductCode);
            Assert.Equal("{9265C29A-DF40-449E-A01C-B792D6BBC8CC}", analysis.Installer.UpgradeCode);
            Assert.Equal(scope, analysis.Installer.Scope);
            Assert.Equal("https://example.com/support", analysis.Installer.HelpLink);
            Assert.Equal("Metadata Author", analysis.Installer.Author);
            Assert.Equal(CreatedUtc, analysis.Installer.CreatedUtc);
            Assert.Equal(LastSavedUtc, analysis.Installer.LastSavedUtc);
            Assert.Equal(DateTimeKind.Utc, analysis.Installer.CreatedUtc?.Kind);
            Assert.Equal("{ACBB58A4-8510-4E5D-A259-D754ADFD80DC}", analysis.Installer.PackageCode);
            Assert.Equal(1, analysis.Installer.MsiCustomActions?.CountExe);
            Assert.Equal(1, analysis.Installer.MsiCustomActions?.CountDll);
            Assert.Equal(original, File.ReadAllBytes(path));
            Assert.Null(analysis.Authenticode);
            Assert.Equal(MsiStageStatus.Complete, analysis.MsiInspection?.Properties);
            Assert.Equal(MsiStageStatus.Complete, analysis.MsiInspection?.Summary);
            Assert.Equal(MsiStageStatus.Complete, analysis.MsiInspection?.CustomActions);
            Assert.Empty(analysis.Installer.MsiCustomActions!.Samples!);

            options.Settings = options.Settings with { IncludeMsiActionSamples = true };
            var preview = FileInspector.Inspect(path, options);
            Assert.Equal(new[] { "1:ExampleDll", "2:ExampleExe" },
                preview.Installer!.MsiCustomActions!.Samples!.OrderBy(s => s).ToArray());

            options.Settings = options.Settings with { SkipNativeMsi = true };
            var before = InspectorMetrics.Msi.Snapshot();
            var skipped = FileInspector.Inspect(path, options);
            Assert.Equal(MsiStageStatus.Disabled, skipped.MsiInspection?.Properties);
            Assert.Equal(before, InspectorMetrics.Msi.Snapshot());

            options.IncludeInstaller = false;
            Assert.Null(FileInspector.Inspect(path, options).Installer);

            options.IncludeAssessment = true;
            options.IncludeAuthenticode = true;
            options.OfflineCertificateValidation = true;
            var unsigned = FileInspector.Analyze(path, options);
            Assert.False(unsigned.Authenticode?.Present);
            Assert.Contains("Sig.Absent", unsigned.Assessment!.Codes);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void MissingOptionalSectionsHaveIndependentOutcomes()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return;
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".msi");
        try
        {
            CreatePackage(path, "Intel;1033", null, basicOnly: true);
            var before = InspectorMetrics.Msi.Snapshot();
            var absent = InspectorMetrics.Msi.StageCounts(MsiStageStatus.Absent);
            var result = FileInspector.Inspect(path, new FileInspector.DetectionOptions
            {
                IncludeInstaller = true, IncludeAuthenticode = false, IncludePermissions = false,
                Settings = InspectionSettings.CaptureDefaults() with
                {
                    EnableMsiSummaryInfo = true, EnableMsiCustomActions = true
                }
            });
            Assert.Equal(MsiStageStatus.Complete, result.MsiInspection?.Properties);
            Assert.Equal(MsiStageStatus.Absent, result.MsiInspection?.Summary);
            Assert.Equal(MsiStageStatus.Absent, result.MsiInspection?.CustomActions);
            var after = InspectorMetrics.Msi.Snapshot();
            var counts = InspectorMetrics.Msi.StageCounts(MsiStageStatus.Absent);
            Assert.Equal(before.Attempts + 1, after.Attempts);
            Assert.Equal(before.Success + 1, after.Success);
            Assert.Equal(absent.CustomActions + 1, counts.CustomActions);
            Assert.Equal(absent.Summary + 1, counts.Summary);
        }
        finally { File.Delete(path); }
    }

    [Theory]
    [InlineData(true, false, MsiStageStatus.Failed, MsiStageStatus.Complete)]
    [InlineData(false, false, MsiStageStatus.Absent, MsiStageStatus.Complete)]
    [InlineData(false, true, MsiStageStatus.Absent, MsiStageStatus.Failed)]
    public void OptionalStagesRunIndependentlyAndFailuresTakePrecedence(bool brokenProperties, bool brokenActions,
        MsiStageStatus properties, MsiStageStatus actions)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return;
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".msi");
        try
        {
            CreatePackage(path, "Intel;1033", null, omitProperties: true,
                brokenProperties: brokenProperties, brokenActions: brokenActions);
            var before = InspectorMetrics.Msi.Snapshot();
            var result = FileInspector.Inspect(path, new FileInspector.DetectionOptions
            {
                IncludeInstaller = true, IncludeAuthenticode = false, IncludePermissions = false,
                Settings = InspectionSettings.CaptureDefaults() with
                {
                    EnableMsiSummaryInfo = true, EnableMsiCustomActions = true
                }
            });
            Assert.Equal(properties, result.MsiInspection?.Properties);
            Assert.Equal(MsiStageStatus.Complete, result.MsiInspection?.Summary);
            Assert.Equal("Metadata Author", result.Installer?.Author);
            Assert.Equal(actions, result.MsiInspection?.CustomActions);
            if (!brokenActions) Assert.Equal(1, result.Installer?.MsiCustomActions?.CountExe);
            else Assert.Equal(AssessmentDecision.Defer, FileInspector.Assess(result).Decision);
            var after = InspectorMetrics.Msi.Snapshot();
            bool failed = brokenProperties || brokenActions;
            Assert.Equal(before.Attempts + 1, after.Attempts);
            Assert.Equal(before.Fail + (failed ? 1 : 0), after.Fail);
            Assert.Equal(before.Skipped + (failed ? 0 : 1), after.Skipped);
            Assert.Equal(before.Success, after.Success);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void VersionAndCountsSurviveMissingOptionalFields()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return;
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".msi");
        try
        {
            Check(MsiOpenDatabaseW(path, new IntPtr(3), out var database));
            try
            {
                Execute(database, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` CHAR(0) PRIMARY KEY `Property`)");
                Execute(database, "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.2.3')");
                Execute(database, "CREATE TABLE `CustomAction` (`Id` CHAR(72) NOT NULL, `Type` SHORT NOT NULL PRIMARY KEY `Id`)");
                Execute(database, "INSERT INTO `CustomAction` (`Id`, `Type`) VALUES ('Example', 2)");
                Check(MsiDatabaseCommit(database));
            }
            finally { MsiCloseHandle(database); }

            var result = FileInspector.Inspect(path, new FileInspector.DetectionOptions
            {
                IncludeInstaller = true, IncludeAuthenticode = false, IncludePermissions = false,
                Settings = InspectionSettings.CaptureDefaults() with
                {
                    EnableMsiCustomActions = true, IncludeMsiActionSamples = true
                }
            });
            Assert.Equal(MsiStageStatus.Complete, result.MsiInspection?.Properties);
            Assert.Equal("1.2.3", result.Installer?.Version);
            Assert.Equal(MsiStageStatus.Complete, result.MsiInspection?.CustomActions);
            Assert.Equal(1, result.Installer?.MsiCustomActions?.CountExe);
            Assert.Empty(result.Installer!.MsiCustomActions!.Samples!);
        }
        finally { File.Delete(path); }
    }

    // Create an actual Windows Installer database; nothing is installed or registered.
    private static void CreatePackage(string path, string template, string? allUsers, bool basicOnly = false,
        bool omitProperties = false, bool brokenProperties = false, bool brokenActions = false)
    {
        Check(MsiOpenDatabaseW(path, new IntPtr(3), out var database)); // MSIDBOPEN_CREATE
        try
        {
            if (brokenProperties)
                Execute(database, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Invalid` CHAR(0) PRIMARY KEY `Property`)");
            else if (!omitProperties)
            {
                Execute(database, "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` CHAR(0) LOCALIZABLE PRIMARY KEY `Property`)");
                var values = new Dictionary<string, string>
                {
                    ["ProductName"] = "Metadata Test " + template,
                    ["Manufacturer"] = "Contoso Caf\u00e9",
                    ["ProductVersion"] = "7.6.4",
                    ["ProductCode"] = "{2D024F6B-4041-460E-BB13-92B340D69A17}",
                    ["UpgradeCode"] = "{9265C29A-DF40-449E-A01C-B792D6BBC8CC}",
                    ["ARPHELPLINK"] = "https://example.com/support"
                };
                if (allUsers != null) values["ALLUSERS"] = allUsers;
                foreach (var pair in values)
                    Execute(database, $"INSERT INTO `Property` (`Property`, `Value`) VALUES ('{pair.Key}', '{pair.Value}')");
            }
            if (basicOnly)
            {
                Check(MsiDatabaseCommit(database));
                return;
            }

            if (brokenActions)
                Execute(database, "CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Invalid` SHORT NOT NULL PRIMARY KEY `Action`)");
            else
            {
                Execute(database, "CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)");
                Execute(database, "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('ExampleExe', 2, 'Example', 'Argument')");
                Execute(database, "INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('ExampleDll', 1, 'Example', 'EntryPoint')");
            }
            Check(MsiGetSummaryInformationW(database, null, 5, out var summary));
            try
            {
                // VT_LPSTR summary template supplies the package target architecture.
                Check(MsiSummaryInfoSetPropertyW(summary, 7, 30, 0, IntPtr.Zero, template));
                Check(MsiSummaryInfoSetPropertyW(summary, 4, 30, 0, IntPtr.Zero, "Metadata Author"));
                Check(MsiSummaryInfoSetPropertyW(summary, 9, 30, 0, IntPtr.Zero, "{ACBB58A4-8510-4E5D-A259-D754ADFD80DC}"));
                SetSummaryTime(summary, 12, CreatedUtc);
                SetSummaryTime(summary, 13, LastSavedUtc);
                Check(MsiSummaryInfoPersist(summary));
            }
            finally { Check(MsiCloseHandle(summary)); }
            Check(MsiDatabaseCommit(database));
        }
        finally { Check(MsiCloseHandle(database)); }
    }

    private static void SetSummaryTime(uint summary, uint property, DateTime time)
    {
        var fileTime = time.ToFileTimeUtc();
        Check(MsiSummaryInfoSetPropertyW(summary, property, 64, 0, ref fileTime, null)); // VT_FILETIME
    }

    private static void Execute(uint database, string query)
    {
        Check(MsiDatabaseOpenViewW(database, query, out var view));
        try { Check(MsiViewExecute(view, 0)); }
        finally { Check(MsiCloseHandle(view)); }
    }

    private static void Check(uint result) => Assert.Equal(0u, result);

    [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint MsiOpenDatabaseW(string path, IntPtr persist, out uint database);
    [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint MsiDatabaseOpenViewW(uint database, string query, out uint view);
    [DllImport("msi.dll", ExactSpelling = true)]
    private static extern uint MsiViewExecute(uint view, uint record);
    [DllImport("msi.dll", ExactSpelling = true)]
    private static extern uint MsiDatabaseCommit(uint database);
    [DllImport("msi.dll", ExactSpelling = true)]
    private static extern uint MsiCloseHandle(uint handle);
    [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint MsiGetSummaryInformationW(uint database, string? path, uint count, out uint summary);
    [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint MsiSummaryInfoSetPropertyW(uint summary, uint property, uint type, int value, IntPtr fileTime, string text);
    [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint MsiSummaryInfoSetPropertyW(uint summary, uint property, uint type, int value, ref long fileTime, string? text);
    [DllImport("msi.dll", ExactSpelling = true)]
    private static extern uint MsiSummaryInfoPersist(uint summary);
}
