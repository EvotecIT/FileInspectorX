using System.Text;
using System.IO.Compression;
using Xunit;

namespace FileInspectorX.Tests;

public sealed class FileAcceptancePolicyTests
{
    private static FileAnalysis Inspect(string content, string name) => FileInspector.Inspect(Encoding.UTF8.GetBytes(content),
        new FileInspector.DetectionOptions { IncludePermissions = false, IncludeAuthenticode = false, IncludeShellProperties = false }, name);

    [Fact]
    public void RecognizedMailboxRequiresAttachmentInspectionCoverage()
    {
        const string fileName = "inventory.mbox";
        var analysis = Inspect("From report@example.invalid Wed Jun 11 08:09:10 2031\n" +
                               "From: report@example.invalid\nTo: inventory@example.invalid\n" +
                               "Date: Wed, 11 Jun 2031 08:09:10 +0000\nSubject: Monthly inventory\n\nReport complete.\n", fileName);

        Assert.Equal("mbox", analysis.Detection?.Extension);
        var result = FileInspector.EvaluateAcceptance(analysis, fileName);
        Assert.Equal(FileAcceptanceDecision.Incomplete, result.Decision);
        Assert.Contains("file-policy:document-coverage-unavailable", result.Reasons);
    }

    [Fact]
    public void RdfXmlRootWithoutStructuralValidationCannotPassAcceptance()
    {
        const string fileName = "inventory.rdf";
        var xml = Encoding.UTF8.GetBytes("<g:RDF xmlns:g='http://www.w3.org/1999/02/22-rdf-syntax-ns#'><inventory></g:RDF>");
        var options = new FileInspector.DetectionOptions {
            Settings = InspectionSettings.CaptureDefaults() with { XmlWellFormednessMaxBytes = 16 }
        };

        var analysis = FileInspector.Inspect(xml, options, fileName);
        var result = FileInspector.EvaluateAcceptance(analysis, fileName);

        Assert.Equal("application/rdf+xml", analysis.Detection?.MimeType);
        Assert.Equal(StructuredValidationOutcome.Skipped, analysis.Detection?.StructuredValidation);
        Assert.NotEqual(FileAcceptanceDecision.Accepted, result.Decision);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public void RdfXmlValidationReadsOriginalBytes(bool invalidUtf8, bool utf16)
    {
        const string name = "inventory.rdf";
        const string xml = "<g:RDF xmlns:g='http://www.w3.org/1999/02/22-rdf-syntax-ns#'><inventory>X</inventory></g:RDF>";
        byte[] bytes = utf16 ? Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(xml)).ToArray() : Encoding.UTF8.GetBytes(xml);
        if (invalidUtf8) bytes[xml.IndexOf('X')] = 0xff;

        var result = FileInspector.Inspect(bytes, new FileInspector.DetectionOptions(), name);

        Assert.Equal("application/rdf+xml", result.Detection?.MimeType);
        Assert.Equal(invalidUtf8 ? StructuredValidationOutcome.Failed : StructuredValidationOutcome.Passed, result.Detection?.StructuredValidation);
    }

    [Fact]
    public void RecognizedCompleteTextIsAcceptedUnderTheSelectedPolicy()
    {
        var analysis = Inspect("A normal message for the recipient.\n", "message.txt");
        var verdict = FileInspector.EvaluateAcceptance(analysis, "message.txt");
        Assert.Equal(FileAcceptanceDecision.Accepted, verdict.Decision);
        Assert.Empty(verdict.Reasons);
    }

    [Theory]
    [InlineData("cmtx", "policyComments", "CommentDefinitions")]
    [InlineData("cmtl", "commentDefinitionResources", "CommentDefinitions")]
    [InlineData("tmplx", "policyTemplate", "TemplateDefinitions")]
    [InlineData("tmpll", "templateDefinitionResources", "TemplateDefinitions")]
    public void GroupPolicyXmlRequiresTheMatchingRoot(string extension, string root, string namespaceName)
    {
        string file = "comment." + extension;
        string schema = "http://www.microsoft.com/GroupPolicy/" + namespaceName;
        string xml = $"<{root} xmlns=\"{schema}\" revision=\"1.0\" schemaVersion=\"1.0\"></{root}>";

        var result = Inspect(xml, file);
        Assert.Equal(extension, result.Detection?.Extension);
        Assert.Equal(ContentKind.Text, result.Kind);
        Assert.Equal(StructuredValidationOutcome.Passed, result.Detection?.StructuredValidation);
        Assert.Equal(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(result, file).Decision);

        foreach (string invalid in new[] { xml.Replace(schema, "urn:other"), xml.Replace(root, "other"), xml + "<other/>" })
            Assert.Equal(FileAcceptanceDecision.Rejected, FileInspector.EvaluateAcceptance(Inspect(invalid, file), file).Decision);
    }

    [Theory]
    [InlineData("<schema><d:dsml xmlns:d=\"http://www.dsml.org/DSML\"><d:directory-schema /></d:dsml></schema>", true)]
    [InlineData("<schema><d:dsml xmlns:d=\"urn:other\"><d:directory-schema /></d:dsml></schema>", false)]
    [InlineData("<schema><d:dsml xmlns:d=\"http://www.dsml.org/DSML\" /></schema>", false)]
    [InlineData("<schema><d:dsml xmlns:d=\"http://www.dsml.org/DSML\"><d:directory-schema /></d:dsml></schema><other />", false)]
    public void ConnectDsmlNeedsTheNamespaceAndDirectorySchema(string content, bool expected)
    {
        const string file = "connector.dsml";
        var result = Inspect(content, file);
        var verdict = FileInspector.EvaluateAcceptance(result, file);
        Assert.Equal(expected ? FileAcceptanceDecision.Accepted : FileAcceptanceDecision.Rejected, verdict.Decision);
        if (expected) Assert.Equal("dsml", result.Detection?.Extension);
    }

    [Theory]
    [InlineData("setupapi.dev.log", "log", "OS Version = 10.0.26100\r\n     Architecture = amd64")]
    [InlineData("settings.ini", "ini", "description = os version = unknown and architecture = unknown")]
    public void SetupApiDeviceLogRequiresSeparateHeaderFields(string file, string expected, string headerFields)
    {
        string content = $"[Device Install Log]\r\n     {headerFields}\r\n\r\n[Device.Installation]\r\nstatus = 1\r\n";
        var result = Inspect(content, file);
        Assert.Equal(expected, result.Detection?.Extension);
        Assert.Equal(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(result, file).Decision);
    }

    [Theory]
    [InlineData("reference.csv", "csv", "profile,input,output\nreference-a.icc,1:2:3,4:5:6\nreference-b.icc,10:20:30,40:50:60\n")]
    [InlineData("settings.yaml", "yml", "service:read: true\nservice:write: false\n")]
    [InlineData("measurements.tsv", "tsv", "12\"\tboard\n8\"\trod\n")]
    [InlineData("labels.tsv", "tsv", "A\t\"x,y\"\nB\t\"p,q\"\n")]
    [InlineData("labels.tsv", "tsv", "\"A\"\t\"x,y\"\n\"B\"\t\"p,q\"\n")]
    [InlineData("labels.tsv", "tsv", "id\t\"value\"units,label\none\t\"item\"extra,word\n")]
    public void TextPunctuationIsInterpretedInTheDocumentFormat(string file, string expected, string content)
    {
        var result = Inspect(content, file);
        Assert.Equal(expected, result.Detection?.Extension);
        Assert.Equal(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(result, file).Decision);
    }

    [Theory]
    [InlineData("cbs", "2026-12-07 12:00:00, Info      CBS    Startup\n2026-12-07 12:00:01, Info      CBS    class update started\n")]
    [InlineData("netlogon", "12/07 12:00:00 [MISC] [1000] starting task\n12/07 12:00:01 [SESSION] [1000] connecting\n")]
    [InlineData("thread-trace", "[12:00:00.012] [ 12] [INFO ] deployment started\n[12:00:04.003] [ 12] [WARN ] service stopped\n")]
    [InlineData("mrt", "----------\nMicrosoft Windows Malicious Software Removal Tool v5.1\nStarted On Mon Dec 7 12:00:00 2026\nResults Summary\n")]
    [InlineData("msi", "=== Verbose logging started: 12/07/2026  12:00:00 ===\nMSI (c) (14:80) [12:00:00:210]: Resetting cached policy values\n")]
    [InlineData("thread-trace", "[12:00:00.012] [ 12] [INFO ] Saved template marker '#!/bin/sh'\n[12:00:04.003] [ 12] [WARN ] service stopped\n")]
    public void KnownAdministrativeLogRecordsDetermineTheType(string format, string content)
    {
        var result = Inspect(content, "admin.log");
        Assert.Equal("text:log-windows-" + format, result.Detection?.Reason);
        Assert.Equal(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(result, "admin.log").Decision);
    }

    [Theory]
    [InlineData("#!/usr/bin/env pwsh\n<#\n2026-12-07 12:00:00, Info      CBS    Startup\n2026-12-07 12:00:01, Info      CBS    Session started\n#>\nWrite-Output 'example'\n", "ps1")]
    [InlineData("2026-12-07 12:00:00, Info      CBS    Startup\n2026-12-07 12:00:01, Info      CBS    Session started\n#!/bin/sh\necho example\n", "sh")]
    public void InterpreterDirectivesTakePrecedenceOverLogRecords(string content, string extension)
    {
        const string file = "admin.log";
        var result = Inspect(content, file);
        Assert.Equal(extension, result.Detection?.Extension);
        Assert.Equal(FileAcceptanceDecision.Rejected, FileInspector.EvaluateAcceptance(result, file).Decision);
    }

    [Theory]
    [InlineData("report.pdf:payload.exe")]
    [InlineData("../report.pdf")]
    [InlineData("C:\\uploads\\report.pdf")]
    [InlineData("report.pdf.")]
    [InlineData("report.pdf ")]
    [InlineData("report\u202eexe.pdf")]
    [InlineData("report\n.pdf")]
    [InlineData("")]
    public void UnsafeClientNamesAreRejectedWithoutEchoingTheName(string name)
    {
        var result = FileInspector.EvaluateAcceptance(Inspect("normal text", "message.txt"), name);
        Assert.Equal(FileAcceptanceDecision.Rejected, result.Decision);
        Assert.Contains("file-policy:invalid-filename", result.Reasons);
        Assert.All(result.Reasons, reason => Assert.StartsWith("file-policy:", reason));
    }

    [Fact]
    public void ARecognizedFileCannotPassWithAMismatchedClientExtension()
    {
        var result = FileInspector.EvaluateAcceptance(Inspect("normal text", "message.txt"), "invoice.pdf");
        Assert.Equal(FileAcceptanceDecision.Rejected, result.Decision);
        Assert.Contains("file-policy:declared-type-mismatch", result.Reasons);
    }

    [Theory]
    [InlineData("<synchronizationRule><id>demo</id><name>Test rule</name></synchronizationRule>")]
    [InlineData("  \r\n<!-- exported settings -->\r\n<sync:rule xmlns:sync=\"urn:test\"><sync:id>demo</sync:id></sync:rule>")]
    [InlineData("<rule/>")]
    public void WellFormedXmlWithoutADeclarationIsRecognizedAndAccepted(string content)
    {
        var analysis = Inspect(content, "SynchronizationRule_demo.xml");
        Assert.Equal("application/xml", analysis.Detection?.MimeType);
        Assert.Equal(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(analysis, "SynchronizationRule_demo.xml").Decision);
        Assert.Equal("application/xml", FileInspector.Detect(Encoding.UTF8.GetBytes(content), declaredExtension: "xml")?.MimeType);
    }

    [Theory]
    [InlineData("This is an ordinary text file.")]
    [InlineData("<rule><id>demo</rule>")]
    [InlineData("<rule/><other/>")]
    [InlineData("<!DOCTYPE rule SYSTEM \"urn:external\"><rule/>")]
    [InlineData("<html><script>window.alert(1)</script></html>")]
    [InlineData("<HTML><BODY onload=\"example()\"/></HTML>")]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"/>")]
    [InlineData("<?xml-stylesheet href=\"theme.css\"?><rule/>")]
    public void AnXmlExtensionDoesNotMakeInvalidOrOtherContentAcceptable(string content)
    {
        var analysis = Inspect(content, "rule.xml");
        Assert.NotEqual(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(analysis, "rule.xml").Decision);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void DeclarationlessXmlLargerThanTheHeaderRequiresACompleteDocument(bool valid)
    {
        const string fileName = "rule.xml";
        string values = string.Concat(Enumerable.Repeat("ordinary document values. ", 1000));
        string xml = "<rule><value>" + values + "</value>" + (valid ? "</rule>" : "</other>");
        byte[] bytes = Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(xml)).ToArray();
        using var stream = new MemoryStream(bytes);
        var options = new FileInspector.DetectionOptions { IncludePermissions = false, IncludeAuthenticode = false, IncludeShellProperties = false };
        var expected = valid ? FileAcceptanceDecision.Accepted : FileAcceptanceDecision.Rejected;
        Assert.Equal(expected, FileInspector.EvaluateAcceptance(FileInspector.Inspect(stream, options, fileName), fileName).Decision);
        Assert.Equal(expected, FileInspector.EvaluateAcceptance(FileInspector.Inspect(bytes, options, fileName), fileName).Decision);
    }

    [Fact]
    public void XmlCharacterLimitDoesNotCountUtf16BytesAsCharacters()
    {
        const string fileName = "rule.xml";
        string xml = "<rule>" + new string('x', 5_000_000) + "</rule>";
        byte[] bytes = Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(xml)).ToArray();
        var options = new FileInspector.DetectionOptions
        {
            IncludePermissions = false,
            IncludeAuthenticode = false,
            IncludeShellProperties = false,
            Settings = InspectionSettings.CaptureDefaults() with { DetectionReadBudgetBytes = bytes.Length }
        };

        var result = FileInspector.Inspect(bytes, options, fileName);

        Assert.Equal(StructuredValidationOutcome.Passed, result.Detection?.StructuredValidation);
        Assert.Equal(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(result, fileName).Decision);
    }

    [Fact]
    public void AdConnectUpgradeHeaderIdentifiesTheLogWithoutItsFilename()
    {
        const string log = "Azure AD Connect Upgrade Verbose: 101 : ======\r\n" +
                           "Azure AD Connect Upgrade Verbose: 101 : Sync Engine Auto Upgrade Starting: 12/07/2026 09:00:00\r\n";
        var result = FileInspector.Detect(Encoding.UTF8.GetBytes(log));
        Assert.Equal("log", result?.Extension);
        Assert.Equal("text:log-adconnect-upgrade", result?.Reason);
    }

    [Fact]
    public void InvalidUtf8CannotBecomeValidXmlThroughReplacementCharacters()
    {
        const string fileName = "rule.xml";
        byte[] bytes = Encoding.UTF8.GetBytes("<rule>x</rule>");
        bytes["<rule>".Length] = 0xff;
        var options = new FileInspector.DetectionOptions { IncludePermissions = false, IncludeAuthenticode = false, IncludeShellProperties = false };
        var analysis = FileInspector.Inspect(bytes, options, fileName);
        Assert.NotEqual(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(analysis, fileName).Decision);
    }

    [Fact]
    public void FileAndStreamValidateTheSameDeclarationlessUtf32Document()
    {
        string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".xml");
        byte[] bytes = new UTF32Encoding(bigEndian: false, byteOrderMark: false).GetBytes("<rule><value>test</value></rule>");
        try
        {
            File.WriteAllBytes(path, bytes);
            using var stream = new MemoryStream(bytes);
            Assert.Equal(StructuredValidationOutcome.Passed, FileInspector.Detect(stream, declaredExtension: "xml")?.StructuredValidation);
            Assert.Equal(StructuredValidationOutcome.Passed, FileInspector.Detect(path)?.StructuredValidation);
        }
        finally { File.Delete(path); }
    }

    [Theory]
    [InlineData("log", "2026-12-07 11:36:31 [INF] event key=ABCD owner=CAFE status=DEAD", "log")]
    [InlineData("txt", "The literal directory values CN=ABC and DC=CB and OU=Data were recorded.", "txt")]
    [InlineData("csv", "Host,\"CN=ABC01,OU=Data,DC=AB,DC=Corp\",\"CN=ABC1,DC=Corp\"", "csv")]
    public void LiteralEqualsInRecordsDoNotMakeTheWholeFileQuotedPrintable(string extension, string line, string expected)
    {
        string file = "export." + extension;
        string text = (extension == "csv" ? "Name,Subject,Issuer\n" : "") + string.Concat(Enumerable.Repeat(line + "\n", 12));
        var result = Inspect(text, file);
        Assert.Equal(expected, result.Detection?.Extension);
        Assert.Equal(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(result, file).Decision);
    }

    [Theory]
    [InlineData("\"ready\"")]
    [InlineData("6")]
    [InlineData("42")]
    [InlineData("-1")]
    [InlineData("\"\"")]
    [InlineData("-42.25e2")]
    [InlineData("true")]
    [InlineData("null")]
    public void ADeclaredJsonDocumentCanContainOneScalar(string json)
    {
        const string file = "value.json";
        var result = Inspect(json, file);
        Assert.Equal("json", result.Detection?.Extension);
        Assert.Equal(StructuredValidationOutcome.Passed, result.Detection?.StructuredValidation);
        Assert.Equal(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(result, file).Decision);
    }

    // Larger than the default 1 MB detection read budget, like Azure AD Connect connector exports.
    private const int LargeStructuredTextBytes = 2_600_000;

    private static string LargeConnectorExport()
    {
        var xml = new StringBuilder("<ma-data>\r\n");
        while (xml.Length < LargeStructuredTextBytes)
            xml.Append("  <ma-partition-data><id>{6A8B0A43-1111-2222-3333-444455556666}</id><name>CN=Users,DC=example,DC=invalid</name></ma-partition-data>\r\n");
        return xml.Append("</ma-data>\r\n").ToString();
    }

    private static string LargeJsonRecords(string separator)
    {
        var json = new StringBuilder();
        while (json.Length < LargeStructuredTextBytes)
            json.Append("{\"id\":1,\"name\":\"alpha beta\",\"enabled\":true}").Append(separator);
        return json.ToString();
    }

    private static byte[] LargeStructuredText(string shape) => shape switch
    {
        "xml" => Encoding.UTF8.GetBytes(LargeConnectorExport()),
        "xml-utf8-bom" => Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(LargeConnectorExport())).ToArray(),
        "xml-utf16-bom" => Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(LargeConnectorExport())).ToArray(),
        "xml-utf16" => Encoding.Unicode.GetBytes(LargeConnectorExport()),
        "xml-declaration" => Encoding.UTF8.GetBytes("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n" + LargeConnectorExport()),
        "xml-malformed" => Encoding.UTF8.GetBytes(LargeConnectorExport().Replace("</ma-data>", "</other>")),
        "json" => Encoding.UTF8.GetBytes("[" + LargeJsonRecords(",\n") + "{\"id\":0}]"),
        "ndjson" => Encoding.UTF8.GetBytes(LargeJsonRecords("\n")),
        _ => throw new ArgumentOutOfRangeException(nameof(shape))
    };

    // The file on disk keeps the declared name, or carries a storage name with the declared name supplied separately.
    private static FileAnalysis InspectAsDeclared(byte[] content, string declaredName, bool declaredOnlyThroughOptions)
    {
        string extension = declaredOnlyThroughOptions ? ".bin" : Path.GetExtension(declaredName);
        string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + extension);
        try
        {
            File.WriteAllBytes(path, content);
            return FileInspector.Inspect(path, new FileInspector.DetectionOptions
            {
                MagicHeaderBytes = 64,
                DeclaredFileName = declaredOnlyThroughOptions ? declaredName : null
            });
        }
        finally { TestHelpers.SafeDelete(path); }
    }

    [Theory]
    [InlineData("xml", "Connector_export.xml", "application/xml", false)]
    [InlineData("xml", "Connector_export.xml", "application/xml", true)]
    [InlineData("xml-utf8-bom", "Connector_export.xml", "application/xml", true)]
    [InlineData("xml-utf16-bom", "Connector_export.xml", "application/xml", false)]
    [InlineData("xml-utf16-bom", "Connector_export.xml", "application/xml", true)]
    [InlineData("xml-utf16", "Connector_export.xml", "application/xml", true)]
    [InlineData("xml-declaration", "Connector_export.xml", "application/xml", false)]
    [InlineData("json", "records.json", "application/json", false)]
    [InlineData("ndjson", "records.ndjson", "application/x-ndjson", false)]
    public void WellFormedStructuredTextLargerThanTheReadBudgetIsValidatedAsDeclared(string shape, string declaredName, string mime, bool declaredOnlyThroughOptions)
    {
        var analysis = InspectAsDeclared(LargeStructuredText(shape), declaredName, declaredOnlyThroughOptions);

        Assert.StartsWith(mime, analysis.Detection?.MimeType);
        Assert.Equal(StructuredValidationOutcome.Passed, analysis.Detection?.StructuredValidation);
        Assert.Equal(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(analysis, declaredName).Decision);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void MalformedXmlLargerThanTheReadBudgetIsNotAccepted(bool declaredOnlyThroughOptions)
    {
        var analysis = InspectAsDeclared(LargeStructuredText("xml-malformed"), "Connector_export.xml", declaredOnlyThroughOptions);

        Assert.NotEqual(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(analysis, "Connector_export.xml").Decision);
    }

    [Theory]
    [InlineData("<rule><id>demo</id></rule>", "SynchronizationRule_demo.xml", "xml")]
    [InlineData("# Notes\n\n- first **item**\n- second item\n", "notes.md", "md")]
    public void DeclaredFileNameSuppliesTheDeclaredTypeForDetection(string content, string declaredName, string extension)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(content);
        var analysis = InspectAsDeclared(bytes, declaredName, declaredOnlyThroughOptions: true);

        Assert.Equal(extension, analysis.Detection?.Extension);
        Assert.Equal(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(analysis, declaredName).Decision);
        var options = new FileInspector.DetectionOptions { DeclaredFileName = declaredName };
        Assert.Equal(extension, FileInspector.Detect(bytes, options)?.Extension);
        using var stream = new MemoryStream(bytes);
        Assert.Equal(extension, FileInspector.Detect(stream, options)?.Extension);
    }

    [Fact]
    public void ShortUtf16JsonScalarPreservesItsDetectedEncoding()
    {
        const string file = "number.json";
        byte[] bytes = Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes("    1")).ToArray();
        var result = FileInspector.Inspect(bytes,
            new() { IncludePermissions = false, IncludeAuthenticode = false, IncludeShellProperties = false }, file);

        Assert.Equal("application/json; charset=utf-16le", result.Detection?.MimeType);
        Assert.Equal(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(result, file).Decision);
    }

    [Theory]
    [InlineData("{\"value\":1}\n", true)]
    [InlineData("{\"value\":1}\n{\"value\":2}\n", true)]
    [InlineData("{\"value\":1}\ntrue\n", true)]
    [InlineData("{\"value\":::1}\n{\"value\":::2}\n", false)]
    [InlineData("{\"value\":1}\n{\"value\":2}\ntrailing log text\n", false)]
    public void JsonLinesRequiresEveryRecordToBeValid(string text, bool valid)
    {
        const string file = "events.jsonl";
        var result = Inspect(text, file);
        var verdict = FileInspector.EvaluateAcceptance(result, file);
        Assert.Equal(valid ? FileAcceptanceDecision.Accepted : FileAcceptanceDecision.Rejected, verdict.Decision);
        if (valid)
        {
            Assert.Equal("ndjson", result.Detection?.Extension);
            Assert.Equal(StructuredValidationOutcome.Passed, result.Detection?.StructuredValidation);
        }
    }

    [Theory]
    [InlineData("data.json", "{\"value\":\"?\"}")]
    [InlineData("data.jsonl", "{\"value\":\"first\"}\n{\"value\":\"?\"}\n")]
    public void InvalidUtf8FailsStructuredJsonValidation(string file, string text)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        bytes[Array.IndexOf(bytes, (byte)'?')] = 0xff;
        var result = FileInspector.Inspect(bytes,
            new() { IncludePermissions = false, IncludeAuthenticode = false, IncludeShellProperties = false }, file);
        Assert.Equal(StructuredValidationOutcome.Failed, result.Detection?.StructuredValidation);
        Assert.Equal(FileAcceptanceDecision.Rejected, FileInspector.EvaluateAcceptance(result, file).Decision);
    }

    [Fact]
    public void JsonLinesDeclarationRetainsInvalidStructureEvenWithMatchingDisabled()
    {
        const string file = "events.jsonl";
        var result = Inspect("{\"value\":::1}", file);
        var verdict = FileInspector.EvaluateAcceptance(result, file, new FileAcceptanceOptions { RequireDeclaredTypeMatch = false });

        Assert.Equal(StructuredValidationOutcome.Failed, result.Detection?.StructuredValidation);
        Assert.Equal(FileAcceptanceDecision.Rejected, verdict.Decision);
        Assert.Contains("file-policy:invalid-structure", verdict.Reasons);
    }

    [Theory]
    [InlineData("events.jsonl", "{\n  \"value\": 1\n}")]
    [InlineData("comment.cmtx", "<?xml version=\"1.0\"?><policyComments xmlns=\"http://www.microsoft.com/GroupPolicy/CommentDefinitions\"/><extra/>")]
    public void InvalidStructuredTextIsRejectedAcrossInputTypes(string file, string content)
    {
        var options = new FileInspector.DetectionOptions { IncludePermissions = false, IncludeAuthenticode = false, IncludeShellProperties = false };
        var policy = new FileAcceptanceOptions { RequireDeclaredTypeMatch = false };
        byte[] bytes = Encoding.UTF8.GetBytes(content);
        string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + "-" + file);
        try
        {
            File.WriteAllBytes(path, bytes);
            using var stream = new MemoryStream(bytes);
            var results = new[] { FileInspector.Inspect(bytes, options, file), FileInspector.Inspect(stream, options, file), FileInspector.Inspect(path, options) };
            foreach (var result in results)
            {
                Assert.Equal(StructuredValidationOutcome.Failed, result.Detection?.StructuredValidation);
                Assert.Contains("file-policy:invalid-structure", FileInspector.EvaluateAcceptance(result, file, policy).Reasons);
            }
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void JsonLinesSizeLimitIsReportedBeforeDecodingAPartialCharacter()
    {
        const string file = "events.jsonl";
        const string prefix = "{\"value\":1}\n{\"value\":2}\n{\"value\":\"";
        var settings = InspectionSettings.CaptureDefaults() with { JsonStructuralValidationMaxBytes = Encoding.UTF8.GetByteCount(prefix) + 1 };
        var bytes = Encoding.UTF8.GetBytes(prefix + "ń\"}\n");
        var result = FileInspector.Inspect(bytes,
            new() { IncludePermissions = false, IncludeAuthenticode = false, IncludeShellProperties = false, Settings = settings }, file);
        Assert.Equal("ndjson", result.Detection?.Extension);
        Assert.Equal(StructuredValidationOutcome.Skipped, result.Detection?.StructuredValidation);
        Assert.NotEqual(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(result, file).Decision);
    }

    [Fact]
    public void QuotedPrintableWithSeparateEncodedEqualsRemainsRecognized()
    {
        var result = Inspect("a=3Db=3Dc=3Dd=3De=3Df=3Dg", "payload.txt");
        Assert.Equal("qp", result.Detection?.Extension);
        Assert.Equal("quoted-printable", result.EncodedKind);
    }

    [Fact]
    public void DelimitersInMultilineQuotedFieldsDoNotSplitCsvRecords()
    {
        const string file = "report.csv";
        var result = Inspect("name,\"first, line\nsecond\",value\nother,\"third, line\nfourth\",value\n", file);
        Assert.Equal("csv", result.Detection?.Extension);
        Assert.Equal(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(result, file).Decision);
    }

    [Theory]
    [InlineData("false true")]
    [InlineData("١٢")]
    [InlineData("001")]
    [InlineData("\"broken")]
    public void AJsonNameDoesNotMakeInvalidScalarsAcceptable(string text) =>
        Assert.NotEqual(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(Inspect(text, "value.json"), "value.json").Decision);

    [Fact]
    public void StructuredDocumentsCanContainLongEncodedLookingValues()
    {
        string opaque = Convert.ToBase64String(Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("reference data. ", 80))));
        const string jsonFile = "data.json";
        var json = Inspect("{\"data\":\"" + opaque + "\"}", jsonFile);
        Assert.Equal("json", json.Detection?.Extension);
        Assert.Equal(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(json, jsonFile).Decision);

        const string xmlFile = "data.xml";
        var xml = Inspect("<data>" + new string('A', 5000) + "</data>", xmlFile);
        Assert.Equal("xml", xml.Detection?.Extension);
        Assert.Equal(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(xml, xmlFile).Decision);
    }

    [Fact]
    public void AMarkdownHeadingAndListDoNotBecomeYaml()
    {
        const string file = "readme.md";
        var analysis = Inspect("# Operations\n\n- First item\n- Second item\n", file);
        Assert.Equal("md", analysis.Detection?.Extension);
        Assert.Equal(FileAcceptanceDecision.Accepted, FileInspector.EvaluateAcceptance(analysis, file).Decision);
    }

    [Fact]
    public void UnknownUnavailableAndPartialEvidenceNeverPasses()
    {
        Assert.Equal(FileAcceptanceDecision.Incomplete, FileInspector.EvaluateAcceptance(null, "input.bin").Decision);
        Assert.Equal(FileAcceptanceDecision.Incomplete, FileInspector.EvaluateAcceptance(new FileAnalysis(), "input.bin").Decision);
        var analysis = Inspect("ordinary text", "message.txt");
        analysis.AnalysisComplete = false;
        Assert.Equal(FileAcceptanceDecision.Incomplete, FileInspector.EvaluateAcceptance(analysis, "message.txt").Decision);
    }

    [Fact]
    public void DetectionOnlyDoesNotEstablishAcceptance()
    {
        var analysis = FileInspector.Inspect(Encoding.UTF8.GetBytes("ordinary text"),
            new FileInspector.DetectionOptions { DetectOnly = true }, "message.txt");
        var result = FileInspector.EvaluateAcceptance(analysis, "message.txt");
        Assert.Equal(FileAcceptanceDecision.Incomplete, result.Decision);
        Assert.Contains("file-policy:analysis-not-completed", result.Reasons);
    }

    [Fact]
    public void OmittingContainerInspectionCannotEstablishDocumentAcceptance()
    {
        var bytes = ZipTestArchive.Create(("word/document.xml", "<document/>"));
        var analysis = FileInspector.Inspect(bytes, new FileInspector.DetectionOptions { IncludeContainer = false, IncludeAuthenticode = false, IncludePermissions = false }, "report.zip");
        var verdict = FileInspector.EvaluateAcceptance(analysis, "report.zip");
        Assert.Equal(FileAcceptanceDecision.Incomplete, verdict.Decision);
        Assert.Contains("file-policy:container-not-completed", verdict.Reasons);
    }

    [Theory]
    [InlineData("7z", "application/x-7z-compressed")]
    [InlineData("rar", "application/vnd.rar")]
    public void RecognizedArchiveWithoutACompletedContainerStageCannotBeAccepted(string extension, string mime)
    {
        var analysis = Inspect("ordinary text", "message.txt");
        analysis.Detection!.Extension = extension;
        analysis.Detection.MimeType = mime;
        analysis.Kind = ContentKind.Archive;
        var verdict = FileInspector.EvaluateAcceptance(analysis, "upload." + extension);
        Assert.Equal(FileAcceptanceDecision.Incomplete, verdict.Decision);
        Assert.Contains("file-policy:container-not-completed", verdict.Reasons);
    }

    [Theory]
    [InlineData("doc", "WordDocument")]
    [InlineData("xls", "Workbook")]
    [InlineData("ppt", "PowerPoint Document")]
    public void LegacyOfficeDirectoryHintsDoNotEstablishFullDocumentAcceptance(string extension, string marker)
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + "." + extension);
        try
        {
            DetectorTests.WriteSyntheticOleDirectoryFile(path, marker);
            var analysis = FileInspector.Inspect(File.ReadAllBytes(path), new FileInspector.DetectionOptions { IncludePermissions = false, IncludeAuthenticode = false }, "document." + extension);
            Assert.Equal(extension, analysis.Detection!.Extension);
            Assert.False(analysis.AnalysisComplete);
            Assert.Contains("office:directory-inspection-only", analysis.AnalysisIssues!);
            Assert.Equal(FileAcceptanceDecision.Incomplete, FileInspector.EvaluateAcceptance(analysis, "document." + extension).Decision);
        }
        finally { TestHelpers.SafeDelete(path); }
    }

    [Fact]
    public void RtfRecognitionDoesNotEstablishActiveContentCoverage()
    {
        var analysis = Inspect("{\\rtf1\\ansi Ordinary text}", "document.rtf");
        Assert.Equal("rtf", analysis.Detection!.Extension);
        var verdict = FileInspector.EvaluateAcceptance(analysis, "document.rtf");
        Assert.Equal(FileAcceptanceDecision.Incomplete, verdict.Decision);
        Assert.Contains("file-policy:document-coverage-unavailable", verdict.Reasons);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void StructuredXmlResourceLimitsRemainPolicyRejectionsInStageEvidence(bool sizeLimit)
    {
        var xml = sizeLimit ? "<?xml version='1.0'?><root>" + new string(' ', 2048) + "</root>" :
            "<?xml version='1.0'?>" + string.Concat(Enumerable.Repeat("<n>", 260)) + string.Concat(Enumerable.Repeat("</n>", 260));
        var options = new FileInspector.DetectionOptions { IncludePermissions = false, IncludeAuthenticode = false,
            Settings = InspectionSettings.CaptureDefaults() with { XmlWellFormednessMaxBytes = sizeLimit ? 128 : 32768 } };
        var analysis = FileInspector.Inspect(Encoding.UTF8.GetBytes(xml), options, "document.xml");
        var reason = sizeLimit ? "xml:validation-size-limit" : "xml:validation-depth-limit";
        Assert.Contains(reason, analysis.StageOutcomes.Single(stage => stage.Stage == InspectionStage.StructuredValidation).Issues);
        var verdict = FileInspector.EvaluateAcceptance(analysis, "document.xml");
        Assert.Equal(FileAcceptanceDecision.Rejected, verdict.Decision);
        Assert.Contains("file-policy:resource-limit", verdict.Reasons);
        Assert.Equal(FileAcceptanceDecision.Incomplete, FileInspector.EvaluateAcceptance(analysis, "document.xml", new FileAcceptanceOptions { RejectResourceLimits = false }).Decision);
    }

    [Fact]
    public void OfficeContentTypesDepthLimitsRemainPolicyRejections()
    {
        var xml = "<Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types'>" +
            string.Concat(Enumerable.Repeat("<n>", 260)) + string.Concat(Enumerable.Repeat("</n>", 260)) + "</Types>";
        var bytes = ZipTestArchive.Create(("[Content_Types].xml", xml), ("word/document.xml", "<document/>"));
        var analysis = FileInspector.Inspect(bytes, new FileInspector.DetectionOptions { IncludePermissions = false, IncludeAuthenticode = false }, "document.docx");
        Assert.Contains("archive:ooxml-content-types-depth-limit", analysis.AnalysisIssues!);
        var verdict = FileInspector.EvaluateAcceptance(analysis, "document.docx");
        Assert.Equal(FileAcceptanceDecision.Rejected, verdict.Decision);
        Assert.Contains("file-policy:resource-limit", verdict.Reasons);
    }

    [Theory]
    [InlineData("External", true)]
    [InlineData("Internal", false)]
    public void WordSettingsRelationshipsDetectExternalTemplatesWithXmlAttributeSyntax(string mode, bool expected)
    {
        var bytes = ZipTestArchive.Create(("word/document.xml", "<document/>"),
            ("word/_rels/settings.xml.rels", "<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'><Relationship Id='r1' Type='http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate' TargetMode = '" + mode + "' Target='file:///untrusted/template.dotm'/></Relationships>"));
        var analysis = FileInspector.Inspect(bytes, new FileInspector.DetectionOptions { IncludeAuthenticode = false, IncludePermissions = false }, "report.docx");
        Assert.Equal(expected, (analysis.Flags & ContentFlags.OfficeRemoteTemplate) != 0);
        if (expected) Assert.Contains("file-policy:active-document", FileInspector.EvaluateAcceptance(analysis, "report.docx").Reasons);
    }

    [Fact]
    public void ArchiveExpansionLimitsRejectTheInputBeforeScannerAdmission()
    {
        using var archiveBytes = new MemoryStream();
        using (var archive = new ZipArchive(archiveBytes, ZipArchiveMode.Create, leaveOpen: true))
        {
            using var writer = new StreamWriter(archive.CreateEntry("word/document.xml", CompressionLevel.Optimal).Open());
            writer.Write(new string('A', 64 * 1024));
        }
        var analysis = FileInspector.Inspect(archiveBytes.ToArray(), new FileInspector.DetectionOptions
        {
            IncludePermissions = false, IncludeAuthenticode = false,
            Settings = InspectionSettings.CaptureDefaults() with { ArchiveMaxCompressionRatio = 2 }
        }, "report.docx");
        Assert.Contains("archive:compression-ratio-limit", analysis.AnalysisIssues!);
        var verdict = FileInspector.EvaluateAcceptance(analysis, "report.docx");
        Assert.Equal(FileAcceptanceDecision.Rejected, verdict.Decision);
        Assert.Contains("file-policy:resource-limit", verdict.Reasons);
    }

    [Theory]
    [InlineData(ContentFlags.PdfEncrypted, "file-policy:encrypted-content")]
    [InlineData(ContentFlags.ArchiveHasEncryptedEntries, "file-policy:encrypted-content")]
    [InlineData(ContentFlags.OoxmlEncrypted, "file-policy:encrypted-content")]
    [InlineData(ContentFlags.ArchiveHasPathTraversal, "file-policy:unsafe-archive-path")]
    [InlineData(ContentFlags.ArchiveHasSymlinks, "file-policy:unsafe-archive-path")]
    public void ObservedOpaqueAndUnsafeContentCannotPassTheDefaultPolicy(ContentFlags flags, string reason)
    {
        var analysis = Inspect("ordinary text", "message.txt");
        analysis.Flags |= flags;
        var result = FileInspector.EvaluateAcceptance(analysis, "message.txt");
        Assert.Equal(FileAcceptanceDecision.Rejected, result.Decision);
        Assert.Contains(reason, result.Reasons);
    }

    [Theory]
    [InlineData("failed", FileAcceptanceDecision.Rejected)]
    [InlineData("timeout", FileAcceptanceDecision.Incomplete)]
    [InlineData("skipped", FileAcceptanceDecision.Incomplete)]
    [InlineData("unavailable", FileAcceptanceDecision.Incomplete)]
    public void StructuredValidationEvidenceIsRequiredEvenWhenRecognitionSucceeded(string status, FileAcceptanceDecision decision)
    {
        var analysis = Inspect("ordinary text", "message.txt");
        analysis.Detection!.ValidationStatus = status;
        Assert.Equal(decision, FileInspector.EvaluateAcceptance(analysis, "message.txt").Decision);
    }

    [Theory]
    [InlineData("/S /GoToR", ContentFlags.PdfHasRemoteActions)]
    [InlineData("/S /GoToE", ContentFlags.PdfHasRemoteActions)]
    [InlineData("/S /ImportData", ContentFlags.PdfHasRemoteActions)]
    [InlineData("/S /SubmitForm", ContentFlags.PdfHasFormSubmission)]
    [InlineData("/S /Submit#46orm", ContentFlags.PdfHasFormSubmission)]
    [InlineData("/Subtype /RichMedia", ContentFlags.PdfHasRichMedia)]
    public void PdfActiveActionsAreDetectedAndRejectedDespiteIncompleteLexicalInspection(string action, ContentFlags expected)
    {
        var analysis = Inspect("%PDF-1.7\n1 0 obj << /Type /Catalog " + action + " >> endobj\n%%EOF", "report.pdf");
        Assert.True((analysis.Flags & expected) != 0);
        var verdict = FileInspector.EvaluateAcceptance(analysis, "report.pdf");
        Assert.Equal(FileAcceptanceDecision.Rejected, verdict.Decision);
        Assert.Contains("file-policy:active-document", verdict.Reasons);
    }

    [Fact]
    public void PdfActionNamesInsideStringsAndCommentsDoNotBecomeActiveContent()
    {
        var analysis = Inspect("%PDF-1.7\n% /SubmitForm /RichMedia\n1 0 obj << /Type /Catalog /Title (/GoToR /SubmitForm) >> endobj\n%%EOF", "report.pdf");
        Assert.Equal(ContentFlags.None, analysis.Flags & (ContentFlags.PdfHasRemoteActions | ContentFlags.PdfHasFormSubmission | ContentFlags.PdfHasRichMedia));
        Assert.Equal(FileAcceptanceDecision.Incomplete, FileInspector.EvaluateAcceptance(analysis, "report.pdf").Decision);
    }

    [Theory]
    [InlineData("application/vnd.ms-office.vbaProject", ContentFlags.HasOoxmlMacros, "file-policy:active-document")]
    [InlineData("application/vnd.ms-office.activeX+xml", ContentFlags.OfficeHasActiveX, "file-policy:active-document")]
    [InlineData("application/vnd.openxmlformats-officedocument.oleObject", ContentFlags.OfficeHasEmbeddedObjects, "file-policy:embedded-payload")]
    public void DeclaredOfficePayloadTypesAreDetectedWithoutConventionalMemberNames(string type, ContentFlags expected, string reason)
    {
        var bytes = ZipTestArchive.Create(("[Content_Types].xml", "<Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types'><Override PartName='/custom/payload.bin' ContentType='" + type + "'/></Types>"),
            ("word/document.xml", "<document/>"), ("custom/payload.bin", "inert fixture"));
        var analysis = FileInspector.Inspect(bytes, new FileInspector.DetectionOptions { IncludePermissions = false, IncludeAuthenticode = false }, "report.docx");
        Assert.True((analysis.Flags & expected) != 0);
        var verdict = FileInspector.EvaluateAcceptance(analysis, "report.docx");
        Assert.Equal(FileAcceptanceDecision.Rejected, verdict.Decision);
        Assert.Contains(reason, verdict.Reasons);
    }

    [Fact]
    public void RelaxingOneContentRestrictionDoesNotTurnPartialPdfInspectionIntoAcceptance()
    {
        var analysis = Inspect("%PDF-1.7\n1 0 obj << /Type /Catalog /S /SubmitForm >> endobj\n%%EOF", "report.pdf");
        var result = FileInspector.EvaluateAcceptance(analysis, "report.pdf", new FileAcceptanceOptions { RejectActiveDocuments = false });
        Assert.Equal(FileAcceptanceDecision.Incomplete, result.Decision);
        Assert.DoesNotContain("file-policy:active-document", result.Reasons);
    }

    [Theory]
    [InlineData("[Content_Types].xml", false)]
    [InlineData("[Content_Types].xml", true)]
    [InlineData("word/_rels/settings.xml.rels", false)]
    [InlineData("word/_rels/settings.xml.rels", true)]
    [InlineData("word/document.xml", false)]
    [InlineData("word/document.xml", true)]
    [InlineData("custom/data.bin", false)]
    [InlineData("custom/data.bin", true)]
    public void DamagedZipEntriesPreserveIncompleteEvidenceAndLaterMacroDetection(string damagedEntry, bool includeMacro)
    {
        using var buffer = new MemoryStream();
        using (var archive = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            using (var writer = new StreamWriter(archive.CreateEntry(damagedEntry, CompressionLevel.Optimal).Open()))
                writer.Write("<fixture>unreadable compressed entry</fixture>");
            if (damagedEntry != "[Content_Types].xml")
            {
                using var writer = new StreamWriter(archive.CreateEntry("[Content_Types].xml", CompressionLevel.NoCompression).Open());
                writer.Write("<Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types'><Override PartName='/word/document.xml' ContentType='application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml'/></Types>");
            }
            if (damagedEntry != "word/document.xml")
            {
                using var writer = new StreamWriter(archive.CreateEntry("word/document.xml", CompressionLevel.NoCompression).Open());
                writer.Write("<document/>");
            }
            if (includeMacro)
            {
                using var writer = new StreamWriter(archive.CreateEntry("word/vbaProject.bin", CompressionLevel.NoCompression).Open());
                writer.Write("inert macro fixture");
            }
        }
        var bytes = buffer.ToArray();
        Assert.Equal(0x04034b50u, BitConverter.ToUInt32(bytes, 0));
        Assert.Equal(8, BitConverter.ToUInt16(bytes, 8));
        int payloadOffset = 30 + BitConverter.ToUInt16(bytes, 26) + BitConverter.ToUInt16(bytes, 28);
        bytes[payloadOffset] = 0xff; // Reserved DEFLATE block type, leaving the central directory intact.
        using (var archive = new ZipArchive(new MemoryStream(bytes), ZipArchiveMode.Read))
            Assert.Throws<InvalidDataException>(() => { using var entry = archive.Entries[0].Open(); entry.CopyTo(Stream.Null); });

        var analysis = FileInspector.Inspect(bytes, new FileInspector.DetectionOptions
        {
            IncludePermissions = false, IncludeAuthenticode = false,
            Settings = InspectionSettings.CaptureDefaults() with { DeepContainerScanEnabled = false }
        }, "report.docx");
        Assert.False(analysis.AnalysisComplete);
        Assert.Contains("archive:inspection-error", analysis.AnalysisIssues!);
        Assert.Equal(includeMacro, (analysis.Flags & ContentFlags.HasOoxmlMacros) != 0);
        var verdict = FileInspector.EvaluateAcceptance(analysis, "report.docx");
        Assert.Equal(includeMacro ? FileAcceptanceDecision.Rejected : FileAcceptanceDecision.Incomplete, verdict.Decision);
        if (includeMacro) Assert.Contains("file-policy:active-document", verdict.Reasons);
    }
}
