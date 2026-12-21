<!-- Badges -->

# FileInspectorX — Content Type Detection and Analysis for .NET and PowerShell

📦 NuGet (Library)

[![nuget downloads](https://img.shields.io/nuget/dt/FileInspectorX?label=nuget%20downloads)](https://www.nuget.org/packages/FileInspectorX)
[![nuget version](https://img.shields.io/nuget/v/FileInspectorX)](https://www.nuget.org/packages/FileInspectorX)

💻 PowerShell Module

[![powershell gallery version](https://img.shields.io/powershellgallery/v/FileInspectorX.svg)](https://www.powershellgallery.com/packages/FileInspectorX)
[![powershell gallery preview](https://img.shields.io/powershellgallery/v/FileInspectorX.svg?label=powershell%20gallery%20preview&colorB=yellow&include_prereleases)](https://www.powershellgallery.com/packages/FileInspectorX)
[![powershell gallery platforms](https://img.shields.io/powershellgallery/p/FileInspectorX.svg)](https://www.powershellgallery.com/packages/FileInspectorX)
[![powershell gallery downloads](https://img.shields.io/powershellgallery/dt/FileInspectorX.svg)](https://www.powershellgallery.com/packages/FileInspectorX)

🛠️ Project Information

[![top language](https://img.shields.io/github/languages/top/EvotecIT/FileInspectorX.svg)](https://github.com/EvotecIT/FileInspectorX)
[![license](https://img.shields.io/github/license/EvotecIT/FileInspectorX.svg)](https://github.com/EvotecIT/FileInspectorX)

👨‍💻 Author & Social

[![Twitter follow](https://img.shields.io/twitter/follow/PrzemyslawKlys.svg?label=Twitter%20%40PrzemyslawKlys&style=social)](https://twitter.com/PrzemyslawKlys)
[![Blog](https://img.shields.io/badge/Blog-evotec.xyz-2A6496.svg)](https://evotec.xyz/hub)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-pklys-0077B5.svg?logo=LinkedIn)](https://www.linkedin.com/in/pklys)
[![Threads](https://img.shields.io/badge/Threads-@PrzemyslawKlys-000000.svg?logo=Threads&logoColor=White)](https://www.threads.net/@przemyslaw.klys)
[![Discord](https://img.shields.io/discord/508328927853281280?style=flat-square&label=discord%20chat)](https://evo.yt/discord)

## What it's all about

FileInspectorX is a library for content type detection (magic bytes + heuristics) and lightweight analysis (containers, PDFs, PE triage, text/script cues) across .NET 10, .NET Standard 2.0 and .NET Framework 4.7.2. A thin PowerShell module provides pipeline‑friendly cmdlets with reusable typed views.

## Install

### NuGet (Library)

```bash
dotnet add package FileInspectorX
```

The base package uses deterministic signatures and heuristics and does not load a model or
ONNX Runtime. Install the optional packages for the capabilities your application uses:

```bash
dotnet add package FileInspectorX.Magika
dotnet add package FileInspectorX.OfficeIMO
```

### PowerShell (Module)

The module supports Windows PowerShell 5.1 and PowerShell 7.6 or later.

```powershell
Install-Module FileInspectorX -Scope CurrentUser
Import-Module FileInspectorX

# Refresh an existing installation, then import in a new PowerShell session
Update-Module FileInspectorX
```

## C# Quick Start

```csharp
using FileInspectorX;

var options = new FileInspector.DetectionOptions { ComputeSha256 = true, MagicHeaderBytes = 16 };
var analysis = FileInspector.Analyze(path, options);

Console.WriteLine($"{analysis.Detection?.Extension} {analysis.Detection?.MimeType} {analysis.Kind} {analysis.Flags}");

// Flatten for tabular/log display
var summary = SummaryView.From(path, analysis);
var perms   = PermissionsView.From(path, analysis.Security);
var sig     = SignatureView.From(path, analysis.Authenticode);

// Detection only
var detOnly = FileInspector.Detect(path, options);
```

### File reports and content understanding

```csharp
var report = FileInspector.AnalyzeReport("quarterly-report.docx");
Console.WriteLine(report.File.Sha256);
Console.WriteLine(report.Content.Text);
foreach (var observation in report.Observations)
    Console.WriteLine($"{observation.Text} [{observation.Evidence}]");
```

`AnalyzeReport` produces schema-v3 reports with exact byte identity, existing analysis
evidence, bounded content and factual explanations. Content includes UTF text, selected
Office XML, ZIP/TAR member inventories and nested reports, image header dimensions,
and WAV, FLAC, ID3 and ISO-BMFF declarations. Typed facts retain their origin and source
offsets where available. PDF text, image OCR, Office layout and spreadsheet calculation
remain outside these readers.

`ReportComparison.Compare(first, second)` explains exact-file, extracted-text,
whole-member, PE-section and sampled-block overlap separately. It includes matched
names, ordinals and coverage; byte overlap does not establish what a program does.
Saved schema-v1 and schema-v2 reports remain readable. Their missing extraction profiles
remain unknown; text overlap requires compatible declared reader profiles.

For native document text and evidence, compose the optional adapter explicitly:

```csharp
using FileInspectorX.OfficeIMO;

var reader = new OfficeImoContentReader();
var report = FileInspector.AnalyzeReport("quarterly-report.docx", new InspectionReportOptions {
    ContentReader = reader
});
Console.WriteLine(report.Content.Text);
foreach (var diagnostic in report.Content.Diagnostics)
    Console.WriteLine($"{diagnostic.Code}: {diagnostic.Message}");
```

The adapter uses the selected OfficeIMO Word, Excel, PowerPoint, PDF, OpenDocument
and RTF owners, Core image metadata and passive CAB/MSI inspection. It preserves
logical locations, embedded claims, page outcomes, repairs and explicit omissions.
Supported complete embedded payloads return to FileInspectorX for bounded nested
analysis. Formulas retain their authored expressions and saved values; inspection
does not calculate them. OCR, rendering, legacy conversion, password entry and
external resource resolution are outside this profile.

The default native source limit is 32 MiB. Source reads, native expansion,
decompression work, retained members and response text have separate finite
allowances. An exhausted native allowance throws `InspectionContentLimitException`;
it does not switch to another text reader. These counters do not establish a hard
process-memory bound. The base `FileInspectorX` package remains independent of OfficeIMO.

The default input limit is 64 MiB with 64 Ki characters of text per reader. Larger
configured inputs can spill their captured snapshot to a private temporary file using
the .NET 10 build or a Windows host. Extraction, nesting and region hashing have
separate finite budgets. Oversized or unreadable input throws; batch APIs retain those failures as
diagnostics. Filesystem enrichment is unavailable for the portable snapshot. See
the [report and local service guide](Docs/file-reports.md).

```powershell
Get-Item -LiteralPath './sample[1].docx' | Get-FileInsight -View Report -DisableMagika
Get-FileInsight -LiteralPath './sample[1].txt' -View Detection -DisableMagika
Get-FileInsight -LiteralPath './sample[1].docx' -View Report -ReportReader Builtin -DisableMagika
```

The [local report application](FileInspectorX.Web) runs on .NET 10 using its included
HTTP and JSON APIs. It provides uploads, a bounded analysis queue with child workers,
hash lookup, text search, JSON export and related files with comparison evidence.
It displays extraction profiles, logical document units, diagnostics, omissions,
fact origins, nested member reports and region coverage, and listens only on localhost.
The enhanced application and PowerShell Report view use OfficeIMO by default.
PowerShell accepts `-ReportReader Builtin`; the local application accepts
`--ContentReader Builtin` to select the core readers.

```bash
dotnet run --project FileInspectorX.Web -- --Port 5088
```

Open the private link printed at startup. Uploads and extracted content remain in the local catalog
until deleted. This host is for local use; public hosting requires authentication,
tenant isolation and operating-system sandboxing. FileInspectorX and OfficeIMO keep
their format capabilities independent through the optional adapter described in the
[dependency assessment](Docs/dependency-assessment.md).

### Acceptance policy for untrusted files

Inspect the bytes, then evaluate their evidence against the original client filename:

```csharp
var analysis = FileInspector.Inspect(path, InspectionProfile.Bounded().CreateOptions());
var acceptance = FileInspector.EvaluateAcceptance(analysis, Path.GetFileName(path));
Console.WriteLine(acceptance.Decision);
foreach (var reason in acceptance.Reasons)
    Console.WriteLine(reason);
```

`Accepted` means the available inspection evidence satisfies the selected policy;
it is not a malware-free guarantee. `Rejected` identifies an observed policy
violation. `Incomplete` means recognition or requested analysis cannot establish
acceptance, including detection-only inspection and unavailable container analysis.
Legacy Office directory hints, RTF and other document carriers without a complete
core content-policy pass also remain incomplete under the default restrictions.
Keep the decision bound to the inspected bytes when storing or transferring a file.

The default policy rejects unsafe client filenames, declared-type mismatches,
failed structured validation, resource-limit exhaustion, encrypted content,
active Office/PDF content, embedded document payloads and unsafe archive paths.
`FileAcceptanceOptions` lets callers select content restrictions. Relaxing a
restriction does not turn unknown or partial evidence into `Accepted`.

The built-in PDF pass remains lexical and incomplete. It recognizes remote
actions, form submission and multimedia names outside strings, comments and
stream payloads, but does not validate or decompress the complete PDF. A caller
must handle `Incomplete` explicitly, for example with quarantine or a separate
successful scanning requirement. Document parsing, macro execution and external
resource fetching are not performed by the acceptance evaluator.

### Optional learned classification

`FileInspectorX.Magika` runs Google's pinned `standard_v3_3` model in C#. It is explicit
because the model and native ONNX Runtime materially increase deployment size. The default
`FileInspectorX` behavior does not change.

```csharp
using FileInspectorX;
using FileInspectorX.Magika;

using var magika = new MagikaContentClassifier(new MagikaClassifierOptions {
    PredictionMode = MagikaPredictionMode.HighConfidence
});

var detection = FileInspector.Detect(path, new FileInspector.DetectionOptions {
    LearnedClassificationMode = LearnedClassificationMode.Assist,
    LearnedClassifier = magika
});

Console.WriteLine(detection?.Extension);
Console.WriteLine(detection?.LearnedClassification?.Prediction?.OutputLabel);
Console.WriteLine(detection?.LearnedClassification?.Prediction?.Probability);
Console.WriteLine(detection?.LearnedClassification?.Disposition);
```

`Assist` records provider failures and continues with deterministic detection. `Required`
throws when the learned provider cannot run. A learned prediction can fill an unknown or
generic low-confidence result, but validated magic and structural evidence stays authoritative.
When they disagree, `LearnedClassification.Disposition` is `Conflict` and both results remain
available for policy decisions.

Reuse a classifier across predictions and dispose it after all active calls finish.
`IntraOpThreadCount` is captured at construction: zero preserves ONNX Runtime's default,
and a positive value configures parallelism within native inference. Concurrent callers
can use additional threads. Measure with the application's workload before tuning it.

The provider accepts ordered batches of complete memory inputs and uses at most 32
feature rows in each native call. Empty and tiny inputs retain their scalar rules.
Native batch kernels can produce different probabilities, so labels and confidence
decisions near a cutoff can also differ from scalar inference.

```csharp
ReadOnlyMemory<byte>[] inputs = {
    File.ReadAllBytes("first.bin"),
    File.ReadAllBytes("second.bin")
};
var predictions = magika.PredictBatch(inputs, cancellationToken);
```

For large files, `Predict(stream, cancellationToken)` reads bounded beginning/end blocks
and preserves borrowed stream position. Scalar and batch cancellation can interrupt
in-flight native inference; each call owns its termination flag, so canceling one call
does not terminate another prediction using the same classifier.

The integration is typed end to end: `MagikaContentClassifier` implements
`ILearnedContentClassifier`, the prediction and arbitration evidence are normal C# models, and
the deterministic detector always runs before learned arbitration. Optional hosts compile the
Magika construction path in only when their feature property is enabled; they do not discover
the provider through reflection. Embedded model metadata uses a source-generated JSON context.
An earlier packaged `net8.0` consumer was published and executed successfully with Native AOT.

The normal PowerShell module bundles the model and native ONNX Runtime companions. Deployment
size depends on the runtime version and the platforms included. For a .NET application that uses
Magika, publish for the application's concrete runtime identifier to include the required native assets.

The cmdlet loads the packaged ONNX native companion for the current process architecture before
constructing `MagikaContentClassifier`. This prevents PowerShell from binding to an unrelated
machine-wide ONNX Runtime.

## C# Recipes

```csharp
// Presentation-ready report + map
var analysis = FileInspector.Analyze(path);
var report = ReportView.From(analysis);
var map = report.ToDictionary();

// Humanize flags if you only have CSV
string flagsShort;
if (!map.TryGetValue("AnalysisFlagsHuman", out var human))
{
    map.TryGetValue("AnalysisFlags", out var csv);
    flagsShort = Legend.HumanizeFlagsCsv(csv?.ToString());
}
else flagsShort = human?.ToString() ?? string.Empty;

// Render a Markdown report (dependency-free)
var md = MarkdownRenderer.From(analysis);

// Include file system metadata + flattened dictionary
var summary2 = FileInspector.InspectWithMetadata(path, new FileInspector.DetectionOptions { MagicHeaderBytes = 64 });
var metadata = summary2.Metadata;

// Optional: top tokens for scripts/logs (disabled by default)
Settings.TopTokensEnabled = true;
Settings.TopTokensMax = 8;
Settings.TopTokensMinLength = 4;
Settings.TopTokensMinCount = 2;

// Compare declared vs detected (with alternatives)
var cmp = FileInspector.CompareDeclaredDetailed(".log", summary2.Analysis.Detection);
Console.WriteLine($"Mismatch? {cmp.Mismatch} Reason={cmp.Reason}");

// Consume typed legends directly
foreach (var entry in Legend.GetAnalysisFlagLegend())
    Console.WriteLine($"{entry.Short} = {entry.Long}");
```

## PowerShell Examples

`-Path` takes existing files. To inspect a directory or wildcard pattern, enumerate it with
`Get-ChildItem -File` and pipe the files to `Get-FileInsight`. Paths containing spaces should be quoted.

```powershell
# Raw is default (full object)
Get-FileInsight -Path .\file.bin | Format-List

# Opt-in compact views
Get-FileInsight -Path .\file.bin -View Summary | Format-Table -Auto

# Other views: Summary | Detection | Permissions | Signature | Analysis | ShellProperties
Get-FileInsight -Path .\file.bin -View Detection | Format-Table -Auto
Get-FileInsight -Path .\file.bin -View Permissions | Format-Table Path,Owner,Group,ModeSymbolic,EveryoneWriteAllowed -Auto
Get-FileInsight -Path .\app.exe -View Signature | Format-List
Get-FileInsight -Path .\package.msix -EnableInstaller -View Installer | Format-Table -Auto
Get-FileInsight -Path .\package.msi -EnableInstaller -View Installer | Format-List
Get-FileInsight -Path .\song.mp3 -EnableShellProperties -View ShellProperties | Format-Table -Auto

# Exclude sections to trim work/shape
Get-FileInsight -Path .\file.bin -ExcludePermissions -ExcludeReferences -ExcludeShellProperties | Format-List

# Back-compat: detection only
Get-FileInsight -Path .\file.bin -DetectOnly | Format-List

# Magika-assisted classification is enabled by default;
# deterministic validators still win conflicts
Get-FileInsight -Path .\source.txt -View Detection |
    Format-List Path,Extension,Confidence,Reason,LearnedClassification

# Use deterministic analysis only
Get-FileInsight -Path .\source.txt -DisableMagika

# Fail the file operation if Magika cannot run
Get-FileInsight -Path .\source.txt -LearnedClassificationMode Required
```

The normal PowerShell module bundles Magika and its ONNX runtime. `Assist` mode is the default:
learned evidence enhances the typed deterministic result, while deterministic validation remains
authoritative on conflicts. A provider failure is recorded without losing the deterministic result.
Use `-DisableMagika` for deterministic-only analysis, or `-LearnedClassificationMode Required`
when provider failure or unavailability must terminate the file operation. Provider-free builds
and unsupported process architectures remain deterministic-only in `Assist` mode and fail closed
when `Required` is requested.

### Installer metadata and platform support

`-View Installer` selects the output shape; `-EnableInstaller` requests metadata parsing. Use
both to inspect a package. This reads metadata without installing or executing it.

| Input | Metadata | Required platform |
| --- | --- | --- |
| `.msi` file | Product name, manufacturer, version, product/upgrade codes, scope and support URLs | Windows, with a real file path |
| `.appx` / `.msix` | Identity name, publisher, version, capabilities and extensions from `AppxManifest.xml` | Windows, Linux or macOS |
| `.vsix` | Extension identity, publisher, version and display name from `extension.vsixmanifest` | Windows, Linux or macOS |

The native MSI reader is available in the Windows `net10.0` and `net472` builds, including the
PowerShell module. The `netstandard2.0` build does not include native MSI parsing.

MSI database inspection is independent of the package's target architecture: x86, x64 and ARM64
packages use the same metadata reader. It does not depend on Magika. Executable installers such
as `.exe` files use executable/signature analysis; they do not expose MSI product properties through
this view. Unsupported inputs, unavailable parsers or missing metadata can yield `Kind = Unknown`.

MSI summary information (author, comments and package code) and custom-action summaries are
separate opt-ins in the .NET settings: `EnableMsiSummaryInfo` and `EnableMsiCustomActions`. They
are disabled by default; `-EnableInstaller` alone reads the product property table. A missing
optional field does not by itself mean the product property read failed.

For a file path, check `FileAnalysis.MsiInspection` for the property, summary and custom action
outcomes. Absent means the section has no relevant data. Unavailable or failed means the reader
could not complete the lookup. `InspectorMetrics.Msi.StageCounts(outcome)` reports per-stage
totals alongside the existing aggregate counters. An absent optional section can accompany a
successful property read. Hosts that isolate native work can set `InspectionSettings.SkipNativeMsi`
on other calls to keep managed installer detection without invoking Windows Installer.

Custom action counts exclude previews by default. To collect up to five action identifiers,
enable `IncludeMsiActionSamples` with `EnableMsiCustomActions`. Names longer than 72 characters or
containing characters outside letters, digits, underscores and dots are redacted. The native reader
does not request command, script or source columns. Hosts that previously displayed commands should
label these samples as action identifiers. If identifiers are unreadable, the reader retries
counts alone. Assessment defers when a requested custom action inventory fails or is unavailable.

For a staged OLE file, a declared MSI filename can trigger read-only native inspection of the
actual file path. Set `SkipNativeMsi` in the host when delegating this work to a child process.

Windows shell properties also require both `-EnableShellProperties` and the desired view.

### PowerShell quick help

```powershell
# Discover parameters and examples
Get-Help Get-FileInsight -Detailed
Get-Help Get-FileInsight -Examples

# Detect-only for all EXE files under the current directory
Get-ChildItem -Filter *.exe -File -Recurse | Get-FileInsight -View Detection | Format-Table -Auto

# Summarize a directory without signature enrichment
Get-ChildItem -File -Recurse | Get-FileInsight -View Summary -ExcludeSignature | Format-Table -Auto
```

## Views

- SummaryView: Path, Kind, Extension, MimeType, Confidence, Reason, Flags
- DetectionView: Path, Extension, MimeType, Confidence, Reason, ReasonDetails, BytesInspected, Sha256Hex, MagicHeaderHex, LearnedClassification
- AnalysisView: container/text/script/PE/Auth summaries
- PermissionsView (Windows & Unix): Owner/Group (+ IDs), ModeOctal/ModeSymbolic, IsExecutable, Everyone/Users/Admins read/write, HasDenyEntries
- SignatureView: Present, EnvelopeSignatureValid, ChainValid, Timestamp, signer info, FileHashMatches, SubjectCN/Org, IssuerCN/Org, IsSelfSigned
- InstallerView: Name/Publisher/Version/Manufacturer/ProductCode for MSI; Identity/Publisher/Display for MSIX/APPX; Publisher for VSIX
- ReferencesView: (generic) FilePath/Url/Command values found in configs (Task XML, scripts.ini), with Exists and Issues flags
- AssessmentView: compact risk score (0–100), decision (Allow/Warn/Block/Defer), and finding codes
  - Codes include: Package.VendorPresent/VendorUnknown/VendorAllowed, Sig.VendorAllowed/Sig.VendorUnknown, Archive.* and Pdf.* flags, etc.
- ShellPropertiesView (Windows only): Windows shell properties (Explorer Details), e.g., Title/Authors/BPM/Initial Key, etc.
  - IncludeEmpty enumerates the full Details property list and can be slower.
- PolicySummaryView (`-View Policy`): decision, recommended action, top risk drivers and categories

## Usage Model: Raw + Views + Exclude Toggles

- Default Raw
  - The cmdlet returns the full `FileAnalysis` object by default (`-View Raw`). This is a single, rich object with Detection, Flags, Security, Authenticode, References, Assessment, Secrets summary, and more. Installer metadata and Windows shell properties require explicit opt-in.

- Views for display
- Use `-View` with `Summary`, `Detection`, `Analysis`, `Permissions`, `Signature`, `References`, `Assessment`, `Policy`, `Installer` or `ShellProperties` to get compact shapes.
  - Every view carries `.Raw` so you can drill back into the full object without re‑invoking.

- Trim work/shape with excludes; enable native enrichment explicitly
  - `-ExcludePermissions`, `-ExcludeSignature`, `-ExcludeReferences`, `-ExcludeContainer`, and `-ExcludeAssessment` trim default analysis. Use `-EnableInstaller` or `-EnableShellProperties` only when in-process native parsing of the input is acceptable.
  - In C#, use `new FileInspector.DetectionOptions { IncludePermissions = false, ... }`.

```csharp
var lean = FileInspector.Analyze(path, new FileInspector.DetectionOptions {
    IncludePermissions = false,
    IncludeReferences = false,
    IncludeShellProperties = false,
    IncludeAuthenticode = true,
    IncludeAssessment = true
});
```

## API Choices: Detect vs Inspect vs Analyze

Pick the API based on how much work you want the library to do and how much metadata you need:

- Detect(path[, options]) → ContentTypeDetectionResult
  - Content type detection with bounded magic/heuristic and structural probes (null if unknown, unless metrics are requested)
  - Some formats need seekable or complete content for structural validation; SHA-256 reads the complete input
  - options can still capture Sha256Hex and MagicHeaderHex

- Inspect(path[, options]) → FileAnalysis (single entry point)
  - If options.DetectOnly = true → returns a minimal FileAnalysis wrapping Detect
  - Otherwise → performs full analysis (same as Analyze)

- Analyze(path[, options]) → FileAnalysis
  - Full analysis: container/PDF/PE/Auth/permissions/script cues/CSV estimates
  - Returns everything Detect provides plus extra flags and metadata

Examples (C#)

```csharp
// Detection only (fast)
var det = FileInspector.Detect(path, new FileInspector.DetectionOptions { MagicHeaderBytes = 16 });

// Single entry point (detect-only)
var detFa = FileInspector.Inspect(path, new FileInspector.DetectionOptions { DetectOnly = true });

// Full analysis
var full = FileInspector.Inspect(path, new FileInspector.DetectionOptions { ComputeSha256 = true });
var summary = full.ToSummaryView(path);

if (!full.AnalysisComplete) {
    Console.WriteLine(string.Join(", ", full.AnalysisIssues ?? Array.Empty<string>()));
}
```

`AnalysisComplete` is `false` when a requested analyzer hits a safety budget or cannot finish.
Assessments return `Defer` in that case, across all assessment profiles, so automation cannot
treat partial evidence as an allow decision.

Deep archive inspection reports entry-count and per-entry byte limits as
`archive:deep-entry-count-limit` and `archive:deep-entry-byte-limit`. Files beyond
those limits remain unexamined even when their names appear in the inventory.
Encrypted payloads and RAR/7z content that cannot be deeply inspected also produce
partial outcomes. Use `AnalysisIssues` and the container stage result when deciding
whether an archive has enough evidence for automatic processing.

`Analyze` and `Inspect` also accept `Stream`, `byte[]`, `ReadOnlyMemory<byte>` and `ReadOnlySpan<byte>` inputs. They use the same content analyzers for archives, PE metadata, certificates, scripts, references and structured text. The optional `fileName` supplies a name or extension hint; it is never opened as a path.

```csharp
var options = new FileInspector.DetectionOptions {
    Settings = InspectionSettings.CaptureDefaults(),
    IncludePermissions = false,
    IncludeShellProperties = false,
    IncludeInstaller = false,
    ComputeSha256 = true,
    CollectMetrics = true
};
var uploaded = FileInspector.Analyze(uploadBytes.AsMemory(), options, fileName: "upload.docx");
var streamed = FileInspector.Inspect(seekableUploadStream, options, fileName: "upload.zip");
```

Full stream analysis requires readable, seekable input, reads complete content from offset zero under the configured limits, and restores the caller's position without closing the stream. Detection-only `Inspect` also accepts forward-only input. Array and memory analysis borrow the content; span analysis finishes within the synchronous call and uses a memory bridge when learned classification is requested. Callers must keep borrowed content stable during inspection.

Portable input has no filesystem identity. Requested permissions, shell properties, MSI installer metadata, native Authenticode policy verification and native/external ETL validation report an explicit unavailable stage with a `:path-required` issue when applicable. Disable path-dependent options when those checks are outside the requested inspection; the default permissions option otherwise makes portable analysis partial.

Embedded signatures and certificate metadata can still be read from content. `IncludeInstaller = true` reads APPX/MSIX and VSIX manifest metadata from portable content, independently of container enrichment. Manifest read failures and XML limits keep analysis incomplete and retain the reason in the installer stage.

Portable archive children use bounded memory input, and missing native trust evidence or incomplete child analysis propagates to the parent archive. Native signer sampling from a real path may use a temporary child file for Windows trust verification.

Unreadable or missing input produces the stable issue `input:read-failed`; assessment defers instead of treating it as a completed inspection. A readable file whose type is unknown remains distinct from a read failure.

`InputStatus` distinguishes `Recognized`, `Unrecognized`, and `Unreadable` input. `Outcome` reports `Complete`, `Partial`, or `InputUnavailable`; `StageOutcomes` records detection, structured validation, SHA-256, learned classification, supported container inspection, and assessment. A validation failure means the validator rejected the content; a skipped or timed-out validation means its evidence is partial. Optional classifier failures and stages skipped by the large-ETL quick scan are also visible in the typed outcome. These properties supplement the compatibility `AnalysisComplete` flag and do not change assessment policy. Callers that require every requested boundary to finish can require `Outcome == InspectionOutcome.Complete` before using the evidence.

Set `DetectionOptions.CollectMetrics = true` to retain immutable measurements on `FileAnalysis.Metrics` or the result of a public `Detect` call. A readable unknown public detection retains an unrecognized result when metrics are requested; nullable detection behavior is preserved when metrics are off and when a file cannot be read. Metrics include stream read calls/bytes, hash bytes, archive entry/payload/limit counters, classifier attempts/failures, total elapsed time, and inclusive stage durations. Stream bytes count instrumented library reads, including repeated probes and memory-backed streams; they are not file size or physical disk I/O. Nested work participates in its enclosing operation, while directory results have independent counters. Stage durations overlap and should not be summed. Metrics are off by default; canceled and required-provider failures still throw. PowerShell exposes the same option as `Get-FileInsight -Path $path -CollectMetrics`.

`ComputeSha256` hashes complete byte arrays, memory, spans, files, and streams. A forward-only stream is consumed from its current position through EOF; seekable streams retain their original position. Complete in-memory ZIP inputs use the same bounded subtype checks as files and seekable streams. ZIP subtype recognition borrows spans for the synchronous read without copying the complete archive.

Classic ZIP and ZIP64 inspection validates the directory offset, entry count and directory size before loading entries. ZIP64 uses its locator and 64-bit end record under the same `ArchiveMaxEntries` and `ArchiveMaxCentralDirectoryBytes` limits, including empty archives. The bounded directory walk also records encryption flags and AES metadata cues. Invalid metadata and split archives produce partial analysis; exceeding a limit reports `archive:entry-count-limit` or `archive:directory-size-limit`. Subtype detection keeps the base ZIP type when this preflight cannot safely inspect a ZIP with a valid local header.

Recursive directory scans skip directory links and Windows junctions while retaining cloud placeholder directories. Disposing `AnalyzeDirectoryAsync` cancels its workers and waits for the producer to finish; an already-running synchronous analysis finishes before disposal returns.

TAR analysis checks full USTAR names, PAX/GNU name overrides, and link targets under the archive entry and metadata budgets. Truncated records, invalid checksums, missing or invalid second end-marker blocks, and unsupported sparse or numeric encodings produce partial analysis with reason codes.

## Detection Ordering & Declared Extension Bias

Detection runs in a stable order so downstream callers can reason about outcomes:

- Magic-byte signatures and fast format checks run first (archives, executables, media, databases, etc.).
- Container refinements (ZIP subtypes, OLE2 subtypes) run next when applicable.
- Text/markup heuristics (JSON/XML/YAML/INI/CSV/PS/Batch/etc.) run after binary checks.
- Plain-text fallback is last when the content looks printable.

Declared extension is used as a bias only for ambiguous/low-confidence cases:

- `Detect(path)` uses the file extension as the declared value automatically.
- `Detect(stream, options, declaredExtension)` and `Detect(ReadOnlySpan<byte>, options, declaredExtension)` let you supply the declared extension to match path-based behavior.
- Bias is applied only for ambiguous text families (e.g., cmd vs bat, admx/adml vs xml, inf vs ini, ini vs toml) and low-confidence generic text (log/txt/md/ps1/psm1/psd1). Strong magic-byte matches are not overridden.
- `CompareDeclared` normalizes leading dots and can fall back to `GuessedExtension` when `Extension` is empty (e.g., ZIP subtypes).
- `CompareDeclaredDetailed` returns the mismatch plus reasoning and detection alternatives (when available).

## Features

- Fast detection: magic bytes + heuristics (images, archives, PDFs, executables, text/markup, scripts, CSV/TSV, DMG/ISO/UDF, EVTX, ESE, RIFF/media, etc.)
- Humanized output: friendly type labels (e.g., “Word document”, “ZIP archive”) and legend‑based flag descriptions via ReportView
- Analysis helpers
  - ZIP/TAR summaries (EntryCount, TopExtensions, nested archive hints)
  - Optional deep container scan (bounded): disguised types, known tool indicators, inner signers summary (see below)
  - PDF flags (JavaScript, OpenAction, AA, Names tree, EmbeddedFiles, ManyEmbeddedFiles)
  - PE triage (machine/subsystem, UPX hint)
  - Text family & CSV/TSV line estimates; generic log/schema cues (IIS W3C, Event XML, Sysmon, LDIF, AAD, MDE)
- Script safety cues (neutral): ps:encoded, ps:iex, py:exec-b64, lua:exec, rb:eval (no raw high‑signal strings)
- Secrets (privacy‑safe counts only): PrivateKey/JWT/KeyPattern
- Permissions snapshot: cross‑platform owner/group + Unix modes; Windows ACL summaries (Everyone/Users/Admins read/write, deny ACEs); MOTW/ADS on Windows
- Signatures: Authenticode summary and optional Windows policy (WinVerifyTrust) + timestamp/EKUs
- Crypto file detection:
  - ASCII‑armored PGP blocks (message/public key/signature)
  - Binary OpenPGP packet header (generic, low‑confidence)
  - DER X.509 certificate (heuristic ASN.1 OID scan)
  - PKCS#12/PFX (ASN.1 OID scan)
- Office & PDF flags:
  - OOXML (Word): Remote template (OfficeRemoteTemplate), possible DDE (OfficePossibleDde)
  - OOXML (Excel): External links (OfficeExternalLinks) and count (OfficeExternalLinksCount)
  - PDF: XFA (PdfHasXfa), Encrypted (PdfEncrypted), ManyIncrementalUpdates (PdfManyIncrementalUpdates)
- Citrix cues: ICA files and Receiver/Workspace configuration (XML)
- AOT‑friendly: safe for NativeAOT
- Name/path checks: BiDi controls, double extension, extension mismatch, suspicious whitespace
- Archive safety: traversal/absolute paths/symlinks flags from ZIP and TAR inspection

## References & Recipes


The library can extract generic references from common configuration files so consumers can validate what will execute or be accessed. This is domain‑agnostic and useful for many scenarios (build pipelines, endpoint hygiene, or pre‑upload checks).

- Extracted kinds: FilePath, Url, Command, EnvVar, RegistryPath, Clsid.
- Current extractors:
  - Windows Task Scheduler Task XML: captures `<Exec><Command>`, `<Arguments>`, `<WorkingDirectory>` and `<ClassId>` (COM handler). Flags unquoted paths, UNC usage, relative paths.
  - GPO scripts INI (scripts.ini / psscripts.ini): captures `nCmd` and `nParameters` values, extracts paths and URLs.

PowerShell

```powershell
# List references from a Task XML
Get-FileInsight -Path .\Task.xml -View References | Format-Table -Auto

# List references in a GPO scripts.ini
Get-FileInsight -Path .\scripts.ini -View References | Format-Table -Auto
```

C#

```csharp
var a = FileInspector.Analyze(path);
foreach (var r in a.References ?? Array.Empty<Reference>())
{
    Console.WriteLine($"{r.Kind} {r.Value} exists={r.Exists} issues={r.Issues}");
}
```

C# (Assessment)

```csharp
var full = FileInspector.Analyze(path);
var assess = FileInspector.Assess(full);
Console.WriteLine($"Score={assess.Score} Decision={assess.Decision} Codes={string.Join(" ", assess.Codes)}");

// Factors show score contributions per code (explainability)
foreach (var kv in assess.Factors)
{
    Console.WriteLine($"{kv.Key} => {kv.Value}");
}
```

PowerShell (Assessment)

```powershell
Get-FileInsight -Path .\file.bin -View Assessment | Format-Table -Auto
```

This stays generic by design. A higher‑level component (e.g., TierBridge) can layer policy (allow/warn/block) using these references and the existing Flags/SecurityFindings.

## Inner Signers Inside Archives (deep scan)

When `Settings.DeepContainerScanEnabled = true`, FileInspectorX can sample a bounded number of inner executables in ZIP archives to provide a quick signer summary without fully extracting archives. The following fields are exposed on `FileAnalysis` and surfaced via `ReportView`:

- `InnerExecutablesSampled`: how many inner EXE/DLLs were sampled (bounded by `DeepContainerMaxEntries` and `DeepContainerMaxEntryBytes`).
- `InnerSignedExecutables`: how many of those were Authenticode‑signed.
- `InnerValidSignedExecutables`: how many had a valid chain or passed WinVerifyTrust (when available).
- `InnerPublisherCounts`: top publishers (SignerSubjectCN) with counts.

Notes:
- This is a best‑effort, privacy‑safe summary for triage. It extracts only sampled entries to a temporary file for analysis and deletes them immediately.
- Implemented for ZIP and TAR. 7z/RAR can be added similarly if needed.

```csharp
var a = FileInspector.Analyze(path);
if (a.InnerExecutablesSampled > 0)
{
    Console.WriteLine($"Inner execs: {a.InnerExecutablesSampled}, signed: {a.InnerSignedExecutables}, valid: {a.InnerValidSignedExecutables}");
    if (a.InnerPublisherCounts != null)
        foreach (var kv in a.InnerPublisherCounts.OrderByDescending(kv => kv.Value).Take(5))
            Console.WriteLine($"  {kv.Key}: {kv.Value}");
}
```

## Friendly Type Labels & ReportView

Use `ReportView.From(FileAnalysis)` for presentation‑ready fields:

- `DetectedTypeFriendly`: a human‑friendly label (e.g., “Word document”, “ZIP archive”, “X.509 certificate”).
- `FlagsHumanShort/Long`: legend‑based humanization of flags and heuristics.
- `AssessmentCodesHuman`: humanized assessment codes.

These are exported via `ReportView.ToDictionary()` for templating/email systems.
Example keys: `DetectedTypeExtension`, `DetectedTypeName`, `DetectionConfidence`, `CompanyName`, `ProductName`, `FileVersion`, `AnalysisFlags`, `AnalysisFlagsHuman`, `AssessmentScore`, `AssessmentDecision`, `AssessmentCodes`, `EncryptedEntryCount`, `InnerFindings`, `TopTokens`.

## Thread Safety Notes

- `Settings` supplies legacy global defaults. Configure it at startup and synchronize runtime updates.
- Use `InspectionSettings` when concurrent operations need different policies. Snapshots copy arrays, sets and dictionaries, and can be shared between threads.
- Each operation copies its `DetectionOptions` before reading input. Directory scans capture those options when enumeration starts.

## Operation Settings, Profiles and Cancellation

Capture defaults while global configuration is stable, then customize the snapshot with a `with` expression:

```csharp
var settings = InspectionSettings.CaptureDefaults() with {
    ArchiveMaxEntries = 1024,
    ArchiveMaxTotalReadBytes = 8L * 1024 * 1024,
    AllowedVendors = new[] { "Microsoft Corporation" },
    VerifyAuthenticodeRevocation = false
};
var profile = InspectionProfile.Bounded(settings);
using var cancellation = new CancellationTokenSource();
var options = profile.CreateOptions(cancellation.Token);
options.ComputeSha256 = true;
var analysis = FileInspector.Inspect(path, options);
```

`Quick` selects detection-only inspection. `Bounded` runs the existing best-effort analysis stages. `Deep` additionally enables nested container inspection within the snapshot's entry, byte and depth limits. Profiles create fresh options; native installer and shell handlers require separate opt-ins. `Analyze` always runs analysis; use `Inspect` to honor the profile's detection-only choice.

Set `DetectionOptions.Settings` directly to use a snapshot with any detection overload, analysis or directory scan. A null value keeps legacy global settings. Analysis results retain the snapshot for later report/reference projections and assessments. `FileInspector.Assess(analysis, settings)` and `AssessMulti` accept an explicit assessment policy override. Capturing legacy defaults does not make concurrent writes to separate global properties atomic.

Cancellation throws `OperationCanceledException`, including in optional learned classification. Detection restores borrowed seekable streams after cancellation and leaves caller-owned streams open. Checks occur between reads, hash chunks, archive entries and analysis stages. Synchronous operating-system calls and providers implementing only `ILearnedContentClassifier` finish their current call before cancellation is observed. Providers can implement `ICancellableLearnedContentClassifier` to receive the token during prediction. Async directory disposal signals cancellation and awaits its in-flight work; the options token and the async enumeration token are linked.

Snapshots retain the exposed comparers of `Dictionary`, `SortedDictionary`, `SortedList`, `HashSet` and `SortedSet`. Read-only wrappers and custom dictionaries/sets that hide their comparer require an explicit comparer through `CaptureDefaults(scoreComparer: ..., toolHashComparer: ..., dangerousExtensionComparer: ...)`. Use `WithDetectionScoreAdjustments`, `WithKnownToolHashes` or `WithDangerousExtensionsOverride` to customize those collections with an explicit comparer. On net472/netstandard2.0, custom `ConcurrentDictionary` instances also require their comparer because those target APIs do not expose it; the built-in score dictionary needs no extra argument.

## Settings Cheatsheet

```csharp
// Deep container scanning (bounded)
Settings.DeepContainerScanEnabled = true;      // default: false
Settings.DeepContainerMaxEntries = 64;         // sample cap
Settings.DeepContainerMaxEntryBytes = 262144;  // per‑entry cap (256 KB)
Settings.DeepContainerMaxDepth = 3;            // nested archive depth cap
Settings.ArchiveMaxEntries = 4096;
Settings.ArchiveMaxCentralDirectoryBytes = 8L * 1024 * 1024;
Settings.ArchiveMaxEntryReadBytes = 1L * 1024 * 1024;
Settings.ArchiveMaxTotalReadBytes = 16L * 1024 * 1024;
Settings.ArchiveMaxCompressionRatio = 200;
Settings.KnownToolNameIndicators = new[] { "pingcastle", "bloodhound" };
Settings.KnownToolHashes = new Dictionary<string,string> { /* name => lowercase sha256 */ };

// Script & secrets scanning
Settings.SecurityScanScripts = true;           // default: true
Settings.SecretsScanEnabled = true;            // default: true
Settings.FindingEvidenceSnippetsEnabled = false; // opt in before exporting source snippets

// Report privacy: MOTW stays available, host ownership/ACL details are opt in
Settings.ReportHostFileMetadataEnabled = false;

// Authenticode (Windows policy optional)
Settings.VerifyAuthenticodeWithWinTrust = true;   // default true on Windows
Settings.VerifyAuthenticodeRevocation = false;    // default

// Vendor allow hints (for assessment)
// Match the exact legal names from publisher identities you have independently verified.
Settings.AllowedVendors = new[] { "Microsoft Corporation", "Your Company Legal Name" };
Settings.VendorMatchMode = VendorMatchMode.Exact;
```

## Flags → Assessment Codes (Quick Map)


- Archive safety
  - ArchiveHasPathTraversal → Archive.PathTraversal (+40)
  - ArchiveHasAbsolutePaths → Archive.AbsolutePath (+15)
  - ArchiveHasSymlinks → Archive.Symlink (+20)
  - ContainerContainsExecutables → Archive.ContainsExecutables (+25)
  - ContainerContainsScripts → Archive.ContainsScripts (+20)
  - ContainerContainsArchives → Archive.ContainsArchives (+15)

- Office / OOXML
  - HasOoxmlMacros → Office.Macros (+30)
  - OfficeRemoteTemplate → Office.RemoteTemplate (+25)
  - OfficePossibleDde → Office.PossibleDde (+15)
  - OfficeExternalLinks → Office.ExternalLinks (+5) [count exposed as OfficeExternalLinksCount]

- PDF
  - PdfHasJavaScript → Pdf.JavaScript (+20)
  - PdfHasOpenAction → Pdf.OpenAction (+15)
  - PdfHasLaunch → Pdf.Launch (+20)
  - PdfHasNamesTree → Pdf.NamesTree (+10)
  - PdfHasXfa → Pdf.Xfa (+10)
  - PdfEncrypted → Pdf.Encrypted (+10)
  - PdfManyIncrementalUpdates → Pdf.ManyUpdates (+5)

- PE hardening
  - PeLooksPackedUpx → PE.PackerSuspect (+20)
  - PeNoAslr → PE.NoASLR (+15)
  - PeNoNx → PE.NoNX (+20)
  - PeNoCfg → PE.NoCFG (+15)
  - PeNoHighEntropyVa (x64) → PE.NoHighEntropyVA (+5)

- Signatures
  - Self‑signed → Sig.SelfSigned (+20)
  - Chain invalid → Sig.ChainInvalid (+25)
  - Bad envelope → Sig.BadEnvelope (+15)
  - Vendor allowed (allowed list) → Sig.VendorAllowed (−10)

- Vendor / Package
  - Vendor present → Package.VendorPresent (0)
  - Vendor allowed (allowed list) → Package.VendorAllowed (−15)
  - Vendor unknown → Package.VendorUnknown (0)
  - MSI CustomActions (EXE/Script/DLL) → Msi.CustomActionExe (+20) / Msi.CustomActionScript (+20) / Msi.CustomActionDll (+10)

- Scripts & secrets (neutral categories)
  - Script.Encoded (+25), Script.IEX (+20), Script.WebDownload (+15), Script.Reflection (+10)
  - Secret.PrivateKey (+40), Secret.JWT (+25), Secret.KeyPattern (+15)

## Assessment Pipeline (Flowchart)

```mermaid
flowchart TD
    A["Input path(s)"] --> B{"Detect (magic + heuristics)"}
    B -->|known| C["ContentTypeDetectionResult"]
    B -->|unknown| C

    C --> D{"Analyze (Include* flags)"}
    D --> D1["Container triage (ZIP/TAR subtype, safety, nested)"]
    D --> D2["Text/Script heuristics + Secrets"]
    D --> D3["Permissions / Ownership"]
    D --> D4["Signatures + Installer metadata"]
    D --> D5["PDF / OOXML flags"]
    D --> D6["Name / Path analysis"]
    D --> E["FileAnalysis"]

    E --> F{"IncludeAssessment?"}
    F -->|Yes| G["Assess() Score + Codes + Factors"]
    F -->|No| H["Return FileAnalysis"]

    G --> I["Decision: Allow / Warn / Block / Defer"]
    I --> J[["Views (optional)"]]
    H --> J

    subgraph Toggles
      T1["IncludeContainer"]
      T2["IncludePermissions"]
      T3["IncludeAuthenticode"]
      T4["IncludeInstaller"]
      T5["IncludeReferences"]
      T6["IncludeAssessment"]
    end

    T1 -.-> D1
    T2 -.-> D3
    T3 -.-> D4
    T4 -.-> D4
    T5 -.-> D2
    T6 -.-> G
```

`Assessment.Factors` reports the actual contributions for each file. Negative values reduce
the score; configured weights and combined signals determine the final result. Incomplete
requested analysis returns `Defer`, even when the available signals have a low score.

## Settings

- HeaderReadBytes (default 4096)
- DetectionReadBudgetBytes (default 1 MB)
- SecurityScanScripts (default true)
- VerifyAuthenticodeWithWinTrust (default true on Windows)
- VerifyAuthenticodeRevocation (default false)
- JS minified heuristics: JsMinifiedMinLength, JsMinifiedAvgLineThreshold, JsMinifiedDensityThreshold
- Assessment thresholds: AssessmentWarnThreshold, AssessmentBlockThreshold
- Vendor allow‑list: AllowedVendors (string[]), VendorMatchMode (Contains|Exact)
 - Secrets: SecretsScanEnabled (default true)

## Secrets Summary (privacy‑safe)

The full object (Raw/FileAnalysis) exposes <code>Secrets</code> with category counts only — no values are stored:

```powershell
$fa = Get-FileInsight -Path .\script.ps1
$fa.Secrets | Format-List
```

```csharp
var fa = FileInspector.Analyze(path);
var s = fa.Secrets;
Console.WriteLine($"privKeys={s?.PrivateKeyCount} jwt={s?.JwtLikeCount} keyPat={s?.KeyPatternCount}");
```

## Signatures (Authenticode)

- Cross‑platform
  - Parses Authenticode PKCS#7 and extracts the content digest (SpcIndirectDataContent)
  - Recomputes PE image digest excluding checksum and WIN_CERTIFICATE table
  - Sets AuthenticodeInfo.FileHashMatches and FileDigestAlgorithm
- Windows (optional)
  - WinVerifyTrust policy verification (catalog-aware) → IsTrustedWindowsPolicy + WinTrustStatusCode

## Permissions & Ownership

- Unix: mode bits via .NET (UnixFileMode); owner/group names via `stat` where available
- Windows: Owner/Group friendly names (NTAccount), ACL summaries
  - EveryoneReadAllowed/EveryoneWriteAllowed
  - BuiltinUsersReadAllowed/BuiltinUsersWriteAllowed
  - AdministratorsReadAllowed/AdministratorsWriteAllowed
  - HasDenyEntries

## Platforms & AOT

- .NET 10, .NET Standard 2.0, .NET Framework 4.7.2
- NativeAOT friendly; WinVerifyTrust runs only on Windows

## Build

- Library: `dotnet build FileInspectorX/FileInspectorX.csproj`
- Tests: `dotnet test`

For local PowerShell testing, build and import the packaged manifest. The manifest loads the module's dependencies in an isolated context on PowerShell 7.

```powershell
Install-Module PSPublishModule -MinimumVersion 3.0.168 -Scope CurrentUser
./Module/Build/Build-Module.ps1 -ConfigurationGateMode Build -SignModule:$false -SkipInstall:$true
Import-Module ./Artefacts/Unpacked/Modules/FileInspectorX/FileInspectorX.psd1 -Force
```

## Notes

- Script “security findings” are neutral codes — reduces AV triggers
- Owner/group on Unix via `stat` when available (fields may be null; mode bits still populate)
