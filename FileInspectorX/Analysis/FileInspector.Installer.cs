using System.Globalization;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Xml;

namespace FileInspectorX;

/// <summary>
/// Installer/package metadata extractors (MSIX/APPX/VSIX manifests and MSI database on Windows).
/// </summary>
public static partial class FileInspector
{
    private static string? GetContentInstallerType(FileAnalysis result)
        => result.GuessedExtension ?? result.Detection?.GuessedExtension ?? result.Detection?.Extension;

    private static bool ContentInstallerApplicable(FileAnalysis result)
        => GetContentInstallerType(result) is "appx" or "msix" or "vsix";

    private static void TryPopulateContentInstaller(InspectionInput input, FileAnalysis result)
    {
        if (GetContentInstallerType(result) is "appx" or "msix") TryPopulateAppxManifest(input, result);
        else if (GetContentInstallerType(result) == "vsix") TryPopulateVsixManifest(input, result);
    }

    private static void CompleteInstallerManifest(FileAnalysis result, ArchiveInspectionBudget budget)
    {
        if (!budget.IsComplete && result.ContentInstallerStatus != InspectionStageStatus.Unavailable)
            result.ContentInstallerStatus = InspectionStageStatus.Partial;
        result.ContentInstallerIssues = budget.Issues;
        ApplyArchiveInspectionBudget(result, budget);
    }

    private static bool TryLoadInstallerManifest(Stream source, long maxBytes, FileAnalysis result,
        ArchiveInspectionBudget budget, out XmlDocument document)
    {
        if (BoundedXmlDocument.TryLoad(source, maxBytes, out document, out var outcome, out var issue)) return true;
        if (outcome is StructuredValidationOutcome.Skipped or StructuredValidationOutcome.Unavailable)
        {
            result.ContentInstallerStatus = outcome == StructuredValidationOutcome.Unavailable
                ? InspectionStageStatus.Unavailable : InspectionStageStatus.Partial;
            budget.AddIssue("archive:installer-manifest-" + issue);
        }
        return false;
    }

    private static void TryPopulateAppxManifest(InspectionInput input, FileAnalysis res)
    {
        res.ContentInstallerStatus = InspectionStageStatus.Completed;
        var budget = ArchiveInspectionBudget.FromSettings();
        try {
            using var fs = input.OpenRead();
            if (!budget.CheckCentralDirectory(fs, out _)) return;
            using var za = new ZipArchive(fs, ZipArchiveMode.Read, leaveOpen: true);
            var entry = za.GetEntry("AppxManifest.xml");
            if (entry == null) return;
            var manifestMaxBytes = Math.Max(1L, Math.Min(int.MaxValue, OperationSettings.ArchiveMaxEntryReadBytes));
            using var s = budget.OpenEntry(entry, checked((int)manifestMaxBytes));
            if (s == null) return;
            if (!TryLoadInstallerManifest(s, manifestMaxBytes, res, budget, out var doc)) return;
            var nsm = new XmlNamespaceManager(doc.NameTable);
            var ns = doc.DocumentElement?.NamespaceURI ?? string.Empty;
            if (!string.IsNullOrEmpty(ns)) nsm.AddNamespace("a", ns);
            string? GetAttr(XmlNode node, string name) => node?.Attributes?[name]?.Value;

            var idNode = !string.IsNullOrEmpty(ns) ? doc.SelectSingleNode("/a:Package/a:Identity", nsm) : doc.SelectSingleNode("/Package/Identity");
            var propsNode = !string.IsNullOrEmpty(ns) ? doc.SelectSingleNode("/a:Package/a:Properties", nsm) : doc.SelectSingleNode("/Package/Properties");
            var capsNode = !string.IsNullOrEmpty(ns) ? doc.SelectSingleNode("/a:Package/a:Capabilities", nsm) : doc.SelectSingleNode("/Package/Capabilities");
            var extsNode = !string.IsNullOrEmpty(ns) ? doc.SelectSingleNode("/a:Package/a:Extensions", nsm) : doc.SelectSingleNode("/Package/Extensions");
            if (idNode == null && propsNode == null) return;

            var identityName = GetAttr(idNode!, "Name")?.Trim();
            var publisher = GetAttr(idNode!, "Publisher")?.Trim();
            var version = GetAttr(idNode!, "Version");
            var hasRequiredIdentity =
                !string.IsNullOrWhiteSpace(identityName) &&
                !string.IsNullOrWhiteSpace(publisher) &&
                IsValidAppPackageVersion(version);

            var info = res.Installer ?? new InstallerInfo();
            if (hasRequiredIdentity)
            {
                info.Kind = InstallerKind.Msix; // default; caller decides if Appx vs Msix via container subtype
                info.IdentityName = identityName;
                info.Publisher = publisher;
                info.Version = version;
            }
            if (propsNode != null)
            {
                var pDisp = propsNode.SelectSingleNode(!string.IsNullOrEmpty(ns) ? "a:PublisherDisplayName" : "PublisherDisplayName", nsm);
                var disp = pDisp?.InnerText?.Trim();
                if (!string.IsNullOrEmpty(disp)) info.PublisherDisplayName = disp;
            }
            // Capabilities
            try {
                if (capsNode != null)
                {
                    var caps = new List<string>(8);
                    foreach (XmlNode c in capsNode.ChildNodes)
                    {
                        if (c.NodeType != XmlNodeType.Element) continue;
                        // localname or qname; include restricted capability name if present
                        string name = c.LocalName;
                        var nAttr = c.Attributes?["Name"]?.Value;
                        if (!string.IsNullOrEmpty(nAttr)) name = name + ":" + nAttr;
                        caps.Add(name);
                    }
                    if (caps.Count > 0) info.Capabilities = caps;
                }
            } catch { }

            // Extensions (categories and protocol names)
            try {
                if (extsNode != null)
                {
                    var exts = new List<string>(8);
                    foreach (XmlNode e in extsNode.ChildNodes)
                    {
                        if (e.NodeType != XmlNodeType.Element) continue;
                        var cat = e.Attributes?["Category"]?.Value ?? e.LocalName;
                        string token = cat;
                        // Protocol name if present
                        var proto = e.SelectSingleNode(".//*[local-name()='Protocol' and @Name]@Name");
                        if (proto != null) token = token + ":" + proto.Value;
                        exts.Add(token);
                    }
                    if (exts.Count > 0) info.Extensions = exts;
                }
            } catch { }

            res.Installer = info;
        } catch (OutOfMemoryException) { throw; }
        catch (OperationCanceledException) { throw; }
        catch { res.ContentInstallerStatus = InspectionStageStatus.Unavailable; budget.AddIssue("archive:installer-manifest-unavailable"); }
        finally { CompleteInstallerManifest(res, budget); }
    }

    private static bool IsValidAppPackageVersion(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        var parts = value!.Split('.');
        if (parts.Length != 4) return false;
        foreach (var part in parts)
        {
            if (!ushort.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out _)) return false;
        }

        return true;
    }

    private static void TryPopulateVsixManifest(InspectionInput input, FileAnalysis res)
    {
        res.ContentInstallerStatus = InspectionStageStatus.Completed;
        var budget = ArchiveInspectionBudget.FromSettings();
        try {
            using var fs = input.OpenRead();
            if (!budget.CheckCentralDirectory(fs, out _)) return;
            using var za = new ZipArchive(fs, ZipArchiveMode.Read, leaveOpen: true);
            var entry = za.GetEntry("extension.vsixmanifest");
            if (entry == null) return;
            var manifestMaxBytes = Math.Max(1L, Math.Min(int.MaxValue, OperationSettings.ArchiveMaxEntryReadBytes));
            using var s = budget.OpenEntry(entry, checked((int)manifestMaxBytes));
            if (s == null) return;
            if (!TryLoadInstallerManifest(s, manifestMaxBytes, res, budget, out var doc)) return;
            var nsm = new XmlNamespaceManager(doc.NameTable);
            var ns = doc.DocumentElement?.NamespaceURI ?? string.Empty;
            if (!string.IsNullOrEmpty(ns)) nsm.AddNamespace("v", ns);
            XmlNode? id = !string.IsNullOrEmpty(ns) ? doc.SelectSingleNode("//v:Identity", nsm) : doc.SelectSingleNode("//Identity");
            XmlNode? disp = !string.IsNullOrEmpty(ns) ? doc.SelectSingleNode("//v:DisplayName", nsm) : doc.SelectSingleNode("//DisplayName");
            var info = res.Installer ?? new InstallerInfo();
            info.Kind = InstallerKind.Vsix;
            if (id != null)
            {
                info.Publisher = id.Attributes?["Publisher"]?.Value;
                info.IdentityName = id.Attributes?["Id"]?.Value ?? id.Attributes?["ID"]?.Value;
                info.Version = id.Attributes?["Version"]?.Value;
            }
            if (disp != null) info.Name = disp.InnerText?.Trim();
            res.Installer = info;
        } catch (OutOfMemoryException) { throw; }
        catch (OperationCanceledException) { throw; }
        catch { res.ContentInstallerStatus = InspectionStageStatus.Unavailable; budget.AddIssue("archive:installer-manifest-unavailable"); }
        finally { CompleteInstallerManifest(res, budget); }
    }

    private static readonly object _msiGlobalLock = new object();

    private static void TryPopulateMsiProperties(string path, FileAnalysis res)
    {
        var result = res.MsiInspection = new MsiInspectionResult();
        if (OperationSettings.SkipNativeMsi) return;
        result.Properties = MsiStageStatus.Unavailable;
        if (OperationSettings.EnableMsiSummaryInfo) result.Summary = MsiStageStatus.Unavailable;
        if (OperationSettings.EnableMsiCustomActions) result.CustomActions = MsiStageStatus.Unavailable;

#if NET8_0_OR_GREATER || NET472
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return;
        // msi.dll is process-global and not reliably re-entrant. A single bounded
        // lock provides the same serialization without retaining attacker paths.
        lock (_msiGlobalLock)
        {
        Breadcrumbs.Write("MSI_PROPS_BEGIN", path: path);
        try {
            InspectorMetrics.Msi.IncAttempt();
            if (!MsiNative.TryOpenDatabase(path, out var hDb)) return;
            using (hDb)
            {
                result.Properties = ReadStage(() => ReadProperties(hDb, res));
                if (OperationSettings.EnableMsiSummaryInfo)
                    result.Summary = ReadStage(() => TryPopulateMsiSummary(hDb, res));
                if (OperationSettings.EnableMsiCustomActions)
                    result.CustomActions = ReadStage(() => HasTable(hDb, "CustomAction")
                        ? TryPopulateMsiCustomActions(hDb, res) : MsiStageStatus.Absent);
            }
            Breadcrumbs.Write("MSI_PROPS_END", path: path);
        } catch (Exception ex) {
            result.Properties = MsiStageStatus.Failed;
            var last = MsiNative.GetLastErrorString();
            Breadcrumbs.Write("MSI_PROPS_ERROR", message: ex.GetType().Name+":"+ex.Message + (string.IsNullOrEmpty(last)?string.Empty:(";"+last)), path: path);
        }
        finally
        {
            InspectorMetrics.Msi.Record(result);
        }
        }

#endif
    }

#if NET8_0_OR_GREATER || NET472
    private static MsiStageStatus ReadProperties(MsiNative.SafeMsiHandle hDb, FileAnalysis res)
    {
        if (!HasTable(hDb, "Property")) return MsiStageStatus.Absent;
        string? Manufacturer = QueryMsiProperty(hDb, "Manufacturer");
        string? ProductName = QueryMsiProperty(hDb, "ProductName");
        string? ProductCode = QueryMsiProperty(hDb, "ProductCode");
        string? ProductVersion = QueryMsiProperty(hDb, "ProductVersion");
        string? UpgradeCode = QueryMsiProperty(hDb, "UpgradeCode");
        string? AllUsers = QueryMsiProperty(hDb, "ALLUSERS");
        string? UrlInfoAbout = QueryMsiProperty(hDb, "ARPURLINFOABOUT");
        string? UrlUpdateInfo = QueryMsiProperty(hDb, "ARPURLUPDATEINFO");
        string? HelpLink = QueryMsiProperty(hDb, "ARPHELPLINK");
        string? SupportUrl = QueryMsiProperty(hDb, "ARPSUPPORTURL");
        string? Contact = QueryMsiProperty(hDb, "ARPCONTACT");
        if (new[] { Manufacturer, ProductName, ProductCode, ProductVersion, UpgradeCode, AllUsers,
            UrlInfoAbout, UrlUpdateInfo, HelpLink, SupportUrl, Contact }.Any(value => !string.IsNullOrWhiteSpace(value)))
        {
            var info = res.Installer ?? new InstallerInfo();
            info.Kind = InstallerKind.Msi;
            info.Manufacturer = Manufacturer;
            info.Name = ProductName;
            info.ProductCode = ProductCode;
            if (!string.IsNullOrWhiteSpace(ProductVersion)) info.Version = ProductVersion;
            if (!string.IsNullOrWhiteSpace(UpgradeCode)) info.UpgradeCode = UpgradeCode;
            // ALLUSERS=2 lets Windows Installer select the context at install time.
            info.Scope = AllUsers switch
            {
                "1" => "PerMachine",
                "2" => "ContextDependent",
                null or "" => "PerUser",
                _ => null
            };
            // URLs/contacts
            if (!string.IsNullOrWhiteSpace(UrlInfoAbout)) info.UrlInfoAbout = UrlInfoAbout;
            if (!string.IsNullOrWhiteSpace(UrlUpdateInfo)) info.UrlUpdateInfo = UrlUpdateInfo;
            if (!string.IsNullOrWhiteSpace(HelpLink)) info.HelpLink = HelpLink;
            if (!string.IsNullOrWhiteSpace(SupportUrl)) info.SupportUrl = SupportUrl;
            if (!string.IsNullOrWhiteSpace(Contact)) info.Contact = Contact;
            res.Installer = info;
            return MsiStageStatus.Complete;
        }
        return MsiStageStatus.Absent;
    }

    private static MsiStageStatus ReadStage(Func<MsiStageStatus> stage)
    {
        try { return stage(); }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return MsiStageStatus.Failed; }
    }

    private static string? QueryMsiProperty(MsiNative.SafeMsiHandle db, string property)
        => QueryValue(db, $"SELECT `Value` FROM `Property` WHERE `Property`='{property}'");

    private static bool HasTable(MsiNative.SafeMsiHandle db, string table)
        => QueryValue(db, $"SELECT `Name` FROM `_Tables` WHERE `Name`='{table}'") != null;

    private static string? QueryValue(MsiNative.SafeMsiHandle db, string query)
    {
        if (!MsiNative.TryOpenView(db, query, out var view)) throw new InvalidDataException();
        using (view)
        {
            if (MsiNative.MsiViewExecute(view.Value, 0) != MsiNative.ERROR_SUCCESS) throw new InvalidDataException();
            if (!Fetch(view, out var row)) return null;
            try { return MsiNative.GetRecordString(row, 1); }
            finally { MsiNative.CloseHandle(row); }
        }
    }

    private static bool Fetch(MsiNative.SafeMsiHandle view, out uint row)
    {
        const int NoMoreItems = 259;
        int code = MsiNative.MsiViewFetch(view.Value, out row);
        if (code == NoMoreItems) return false;
        if (code != MsiNative.ERROR_SUCCESS || row == 0) throw new InvalidDataException();
        return true;
    }

    private static MsiStageStatus TryPopulateMsiSummary(MsiNative.SafeMsiHandle hDb, FileAnalysis res)
    {
        const uint PID_AUTHOR = 4; const uint PID_COMMENTS = 6; const uint PID_REVNUMBER = 9;
        const uint PID_CREATE_DTM = 12; const uint PID_LASTSAVE_DTM = 13;
        if (!MsiNative.TryGetSummaryInfo(hDb, out var hSum)) return MsiStageStatus.Unavailable;
        using (hSum)
        {
            string? author = MsiNative.GetSummaryString(hSum, PID_AUTHOR);
            string? comments = MsiNative.GetSummaryString(hSum, PID_COMMENTS);
            string? rev = MsiNative.GetSummaryString(hSum, PID_REVNUMBER);
            DateTime? created = MsiNative.GetSummaryFileTime(hSum, PID_CREATE_DTM);
            DateTime? lastSaved = MsiNative.GetSummaryFileTime(hSum, PID_LASTSAVE_DTM);
            if (string.IsNullOrEmpty(author) && string.IsNullOrEmpty(comments) && string.IsNullOrWhiteSpace(rev) &&
                !created.HasValue && !lastSaved.HasValue) return MsiStageStatus.Absent;
            if (!string.IsNullOrEmpty(author) || !string.IsNullOrEmpty(comments))
            {
                var info = res.Installer ?? new InstallerInfo();
                info.Kind = InstallerKind.Msi;
                if (!string.IsNullOrEmpty(author)) info.Author = author;
                if (!string.IsNullOrEmpty(comments)) info.Comments = comments;
                res.Installer = info;
            }
            if (!string.IsNullOrWhiteSpace(rev))
            {
                var info = res.Installer ?? new InstallerInfo();
                info.Kind = InstallerKind.Msi;
                info.PackageCode = rev;
                res.Installer = info;
            }
            if (created.HasValue || lastSaved.HasValue)
            {
                var info = res.Installer ?? new InstallerInfo();
                info.Kind = InstallerKind.Msi;
                info.CreatedUtc = created;
                info.LastSavedUtc = lastSaved;
                res.Installer = info;
            }
        }
        return MsiStageStatus.Complete;
    }

    private static MsiStageStatus TryPopulateMsiCustomActions(MsiNative.SafeMsiHandle hDb, FileAnalysis res)
    {
        if (OperationSettings.IncludeMsiActionSamples)
        {
            var status = ReadStage(() => ReadActions(hDb, res, preview: true));
            if (status != MsiStageStatus.Failed) return status;
        }
        // A missing or unreadable identifier column must not suppress readable counts.
        return ReadActions(hDb, res, preview: false);
    }

    private static MsiStageStatus ReadActions(MsiNative.SafeMsiHandle hDb, FileAnalysis res, bool preview)
    {
        int exe=0, dll=0, script=0, other=0; var samples = new List<string>(5);
        string query = preview ? "SELECT `Type`,`Action` FROM `CustomAction`" : "SELECT `Type` FROM `CustomAction`";
        if (!MsiNative.TryOpenView(hDb, query, out var hView)) return MsiStageStatus.Failed;
        using (hView)
        {
            if (MsiNative.MsiViewExecute(hView.Value, 0) != MsiNative.ERROR_SUCCESS) return MsiStageStatus.Failed;
            while (Fetch(hView, out var hRec))
            {
                try
                {
                    if (!int.TryParse(MsiNative.GetRecordString(hRec, 1), out var type)) return MsiStageStatus.Failed;
                    int kind = type & 0x0007;
                    switch (kind)
                    {
                        case 1: dll++; break;
                        case 2: exe++; break;
                        case 5: case 6: script++; break;
                        default: other++; break;
                    }
                    if (preview && samples.Count < 5)
                    {
                        string id = MsiNative.GetRecordString(hRec, 2) ?? "";
                        samples.Add(id.Length is > 0 and <= 72 && id.All(c => char.IsLetterOrDigit(c) || c is '_' or '.')
                            ? $"{kind}:{id}" : $"{kind}:[redacted]");
                    }
                }
                finally { _ = MsiNative.CloseHandle(hRec); }
            }
            if (exe+dll+script+other > 0)
            {
                var info = res.Installer ?? new InstallerInfo();
                info.Kind = InstallerKind.Msi;
                info.MsiCustomActions = new MsiCustomActionSummary { CountExe = exe, CountDll = dll, CountScript = script, CountOther = other, Samples = samples };
                res.Installer = info;
                return MsiStageStatus.Complete;
            }
            return MsiStageStatus.Absent;
        }
    }
#endif
}

// (no extra partial declarations here)
