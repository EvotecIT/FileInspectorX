using Xunit;

namespace FileInspectorX.Tests;

public class TextDetectionsTests {
    [Theory]
    [InlineData("2031.283.06:09:10.12;station opened\n2031.283.06:09:11.05;antenna,ready\n2031.283.06:09:11.32;sample,1,2,3\n", null, "log", "text/plain")]
    [InlineData("lobby=1|2\nwarehouse=3|4\nworkshop=5|6\n", null, "txt", "text/plain")]
    [InlineData("lobby=1|2\nwarehouse=3|4\nworkshop=5|6\n", "csv", "csv", "text/csv")]
    [InlineData("shelf=A|count|location\nshelf=B|6|lobby\nshelf=C|8|warehouse\n", null, "csv", "text/csv")]
    [InlineData("shelf=A|location\nshelf=B|lobby\nshelf=C|warehouse\n", null, "csv", "text/csv")]
    public void ClassifiesTextRecordsByStructure(string text, string? declaredExtension, string expectedExtension, string expectedMime)
    {
        var result = FileInspector.Detect(System.Text.Encoding.UTF8.GetBytes(text), declaredExtension: declaredExtension);

        Assert.Equal(expectedExtension, result?.Extension);
        Assert.Equal(expectedMime, result?.MimeType);
    }

    [Fact]
    public void FixedWidthRowsAreNotAStandaloneBase64Payload()
    {
        string text = "time      status  reading\n" + new string('_', 80) + "\n" +
                      string.Concat(Enumerable.Range(0, 40).Select(i => $"20310611 {i:D4} OK       12345678\n"));

        var result = FileInspector.Detect(System.Text.Encoding.UTF8.GetBytes(text));

        Assert.Equal("text/plain", result?.MimeType);
    }

    [Fact]
    public void NumberedReportLinesAreNotAStandaloneHexPayload()
    {
        string text = "sample 1 found with 250 records, describing count\n\tlocation (6.2,-4.7,5.1)\n" +
                      string.Concat(Enumerable.Range(100, 250).Select(i => $"\t{i}\n"));

        var result = FileInspector.Detect(System.Text.Encoding.UTF8.GetBytes(text), declaredExtension: "log");

        Assert.Equal("log", result?.Extension);
    }

    [Theory]
    [InlineData(false, "eml", "message/rfc822")]
    [InlineData(true, "mbox", "application/mbox")]
    public void MailEnvelopeIsRecognizedAfterABoundedSeriesOfExtensionHeaders(bool mailbox, string extension, string mime)
    {
        string message = (mailbox ? "From report@example.invalid Wed Jun 11 08:09:10 2031\n" : "") +
                         string.Concat(Enumerable.Range(0, 28).Select(i => $"X-Trace-{i}: Checked\n")) +
                         "From: report@example.invalid\nTo: inventory@example.invalid\n" +
                         "Date: Wed, 11 Jun 2031 08:09:10 +0000\nSubject: Shelf count\n\nReport complete.\n";

        var result = FileInspector.Detect(System.Text.Encoding.UTF8.GetBytes(message));

        Assert.Equal(extension, result?.Extension);
        Assert.Equal(mime, result?.MimeType);
    }

    [Theory]
    [InlineData("", "eml")]
    [InlineData("From report@example.invalid Wed Jun 11 08:09:10 2031\n", "mbox")]
    [InlineData("From MAILER-DAEMON Wed Jun 11 08:09:10 2031\n", "mbox")]
    public void MailWithQuotedPrintableBodyKeepsTheEnvelopeFormat(string separator, string extension)
    {
        string message = separator + "From: report@example.invalid\nTo: inventory@example.invalid\n" +
                         "Date: Wed, 11 Jun 2031 08:09:10 +0000\nSubject: Monthly inventory\n" +
                         "Content-Transfer-Encoding: quoted-printable\n\nShelf=20count=3A 12\n";

        Assert.Equal(extension, FileInspector.Detect(System.Text.Encoding.UTF8.GetBytes(message))?.Extension);
    }

    [Theory]
    [InlineData("<?xml version='1.0'?><graph:RDF xmlns:graph='http://www.w3.org/1999/02/22-rdf-syntax-ns#'/>", "application/rdf+xml")]
    [InlineData("<?xml version='1.0'?><graph:RDF xmlns:graph='urn:example:graph' xmlns:unused='http://www.w3.org/1999/02/22-rdf-syntax-ns#'/>", "application/xml")]
    public void RdfXmlSubtypeRequiresQualifiedRoot(string xml, string mime)
    {
        var result = FileInspector.Detect(System.Text.Encoding.UTF8.GetBytes(xml));

        Assert.Equal("xml", result?.Extension);
        Assert.Equal(mime, result?.MimeType);
        Assert.Equal(mime == "application/xml", FileInspector.CompareDeclared("rdf", result).Mismatch);
    }

    [Fact]
    public void SlashDatedLogEntriesWithIndentedDetailsDetectAsLog()
    {
        const string log = "4/7/2032 1:08:05 PM: Backup started\n  location: archive\n" +
                           "4/7/2032 1:08:12 PM: Backup completed\n  result: success\n";

        var result = FileInspector.Detect(System.Text.Encoding.UTF8.GetBytes(log), declaredExtension: "txt");

        Assert.NotNull(result);
        Assert.Equal("log", result!.Extension);
        Assert.Equal("text/plain", result.MimeType);
    }

    [Fact]
    public void FoldedMailHeadersKeepATableInTheBodyFromDecidingTheFormat()
    {
        const string email = "X-Delivery-Note: accepted;\r\n\tquery=finished\r\n" +
                             "From: sender@example.invalid\r\nTo: recipient@example.invalid\r\n" +
                             "Date: Wed, 7 Apr 2032 13:08:05 +0000\r\n\r\n" +
                             "[schedule.daily]\r\ntime = 13:08:05\r\n";

        var result = FileInspector.Detect(System.Text.Encoding.UTF8.GetBytes(email), declaredExtension: "txt");

        Assert.NotNull(result);
        Assert.Equal("eml", result!.Extension);
        Assert.Equal("message/rfc822", result.MimeType);
    }

    [Theory]
    [InlineData("From: lobby\nTo: warehouse\n\nschedule: daily\nenabled: true\n")]
    [InlineData("from: scheduler@example.invalid\nto: operations@example.invalid\ndate: 2034-06-11\n\nenabled: true\n")]
    public void RoutingSettingsWithFromAndToKeysDetectAsYaml(string yaml)
    {
        var result = FileInspector.Detect(System.Text.Encoding.UTF8.GetBytes(yaml), declaredExtension: "txt");

        Assert.NotNull(result);
        Assert.Equal("yml", result!.Extension);
        Assert.Equal("application/x-yaml", result.MimeType);
    }

    [Theory]
    [InlineData("<HTML><HEAD><TITLE>Status</TITLE></HEAD><BODY><SCRIPT>function update() { window.alert('ready'); }</SCRIPT></BODY></HTML>")]
    [InlineData("\r\n <HEAD><TITLE>Status</TITLE></HEAD><BODY><SCRIPT>function update() { window.alert('ready'); }</SCRIPT></BODY>")]
    [InlineData("<!-- generated > archived -->\n<!-- overview -->\n<!DOCTYPE html>\n<title>Report</title><p>Finished</p><script>window.alert('finished');</script>")]
    [InlineData("<head><!-- <title-fragment> is a placeholder --><title>Inventory</title></head><body><script>window.alert('loaded');</script></body>")]
    [InlineData("<head><script>var prefix = '<?';</script><title>Inventory</title></head><body>Counted</body>")]
    [InlineData("<head><script data-note=owner's>window.alert('loaded');</script><title>Inventory</title></head><body>Counted</body>")]
    [InlineData("<head><style data-filter=rule=\"priority>p { color: red; }</style><meta charset=utf-8></head><body>Ready</body>")]
    [InlineData("<head><style>p::before { content: \"<!--\"; }</style><title>Inventory</title></head><body>Counted</body>")]
    [InlineData("<head><script>const marker = '<!--';</script><title>Inventory</title></head><body><!-- Catalog -->Counted</body>")]
    [InlineData("<head><style>p::before { content: \"<![CDATA[\"; }</style><title>Inventory</title></head><body>Counted</body>")]
    [InlineData("<head><script><!--<script></script><div data-template=\"x>--></script><title>Inventory</title></head><body>Counted</body>")]
    public void LegacyHtmlWithInlineScriptKeepsHtmlAsTheDocumentType(string html)
    {
        var result = FileInspector.Detect(System.Text.Encoding.UTF8.GetBytes(html), declaredExtension: "txt");

        Assert.NotNull(result);
        Assert.Equal("html", result!.Extension);
        Assert.Equal("text/html", result.MimeType);
    }

    [Fact]
    public void HtmlWithOmittedRootAndXmlExtensionKeepsHtmlWhenXmlValidationFails()
    {
        const string html = "<head><style>p::before { content: \"<!--\"; }</style><title>Inventory</title></head><body>Counted</body>";

        var result = FileInspector.Detect(System.Text.Encoding.UTF8.GetBytes(html), declaredExtension: "xml");

        Assert.Equal("html", result?.Extension);
    }

    [Theory]
    [InlineData("<head><!-- <title>Draft</title> --><counter>3</counter></head>")]
    [InlineData("<head><![CDATA[<title-template><title>Draft</title>]]><counter>3</counter></head>")]
    [InlineData("<head><?render <title-draft><title>Draft</title> ?><counter>3</counter></head>")]
    [InlineData("<head><script><![CDATA[</script><title>Schedule</title>]]></script><counter>7</counter></head>")]
    [InlineData("<head><style><!-- </style><meta charset='utf-8'/> --></style><counter>7</counter></head>")]
    public void TitleOutsideMarkupDoesNotTurnAnXmlHeadElementIntoHtml(string xml)
    {
        var result = FileInspector.Detect(System.Text.Encoding.UTF8.GetBytes(xml), declaredExtension: "xml");

        Assert.Equal("xml", result?.Extension);
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("txt", false)]
    [InlineData("xml", false)]
    [InlineData("xml", true)]
    public void ValidXmlDiscardsHtmlEvidenceFoundOnlyInsideRawText(string? declaredExtension, bool declaration)
    {
        const string xml = "<head><script><![CDATA[</script><title>Schedule</title>]]></script><counter>7</counter></head>";
        var bytes = System.Text.Encoding.UTF8.GetBytes(declaration ? "<?xml version='1.0'?>" + xml : xml);
        using var stream = new MemoryStream(bytes);

        var memoryDetection = FileInspector.Detect(bytes, declaredExtension: declaredExtension);
        var streamDetection = FileInspector.Detect(stream, declaredExtension: declaredExtension);

        foreach (var detection in new[] { memoryDetection, streamDetection })
        {
            Assert.NotNull(detection);
            Assert.Equal("xml", detection!.Extension);
            Assert.Equal(StructuredValidationOutcome.Passed, detection.StructuredValidation);
            Assert.False(detection.IsDangerous);
            Assert.DoesNotContain(detection.Candidates ?? Array.Empty<ContentTypeDetectionCandidate>(), candidate => candidate.Extension == "html");
            Assert.DoesNotContain(detection.Alternatives ?? Array.Empty<ContentTypeDetectionCandidate>(), candidate => candidate.Extension == "html");
        }
    }

    [Fact]
    public void ExplicitHtmlHintResolvesAHeadThatAlsoParsesAsXml()
    {
        const string markup = "<head><script><![CDATA[</script><title>Schedule</title>]]></script><counter>7</counter></head>";

        var result = FileInspector.Detect(System.Text.Encoding.UTF8.GetBytes(markup), declaredExtension: "html");

        Assert.Equal("html", result?.Extension);
    }

    [Fact]
    public void Csv_Semicolon_Detected() {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try {
            File.WriteAllText(p, "a;b;c\n1;2;3\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("csv", r!.Extension);
            Assert.Equal("text/csv", r.MimeType);
        } finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Csv_Utf8Bom_SingleLine_Detected()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".csv");
        try
        {
            // Write UTF-8 BOM + header-only CSV
            var bom = new byte[] { 0xEF, 0xBB, 0xBF };
            using (var fs = File.Create(p))
            {
                fs.Write(bom, 0, bom.Length);
                var txt = System.Text.Encoding.UTF8.GetBytes("Col1,Col2,Col3\n");
                fs.Write(txt, 0, txt.Length);
            }
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("csv", r!.Extension);
            Assert.Equal("text/csv", r.MimeType);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Csv_Utf8Bom_TwoLines_Detected()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".csv");
        try
        {
            var bom = new byte[] { 0xEF, 0xBB, 0xBF };
            using (var fs = File.Create(p))
            {
                fs.Write(bom, 0, bom.Length);
                var txt = System.Text.Encoding.UTF8.GetBytes("A,B,C\n1,2,3\n");
                fs.Write(txt, 0, txt.Length);
            }
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("csv", r!.Extension);
            Assert.Equal("text/csv", r.MimeType);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Tsv_SingleLine_Detected()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".tsv");
        try
        {
            File.WriteAllText(p, "a\tb\tc\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("tsv", r!.Extension);
            Assert.Equal("text/tab-separated-values", r.MimeType);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void JavaScript_Object_Call_Not_Csv()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".js");
        try
        {
            var txt = "jsVectorMap.addMap('x',{ \"paths\": { \"A\": { \"path\": \"M0,0\", \"name\": \"A\" }, \"B\": { \"path\": \"M1,1\", \"name\": \"B\" } }, \"insets\": [ { \"width\": 900, \"height\": 500, \"bbox\": [ { \"x\": 1, \"y\": 2 }, { \"x\": 3, \"y\": 4 } ] } ] });";
            File.WriteAllText(p, txt);
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("js", r!.Extension);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Python_Heuristic_Detected() {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try {
            File.WriteAllText(p, "import os\n\nif __name__ == '__main__':\n    print('hi')\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("py", r!.Extension);
            Assert.Equal("text/x-python", r.MimeType);
        } finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Ruby_Heuristic_Detected() {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try {
            File.WriteAllText(p, "class Greeter\n  def hi\n    puts 'hi'\n  end\nend\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("rb", r!.Extension);
            Assert.Equal("text/x-ruby", r.MimeType);
        } finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Lua_Heuristic_Detected() {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try {
            File.WriteAllText(p, "local function hi() end\nfunction test() end\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("lua", r!.Extension);
            Assert.Equal("text/x-lua", r.MimeType);
        } finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Bracketed_Levels_Not_Json() {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try {
            File.WriteAllText(p, "[INFO] started\n[ERROR] failed\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.NotEqual("json", r!.Extension);
        } finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Bracketed_Timestamp_Log_Detected()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".log");
        try
        {
            File.WriteAllText(p, "[2023-11-27 12:29:40] [i] Started\n[2023-11-27 12:29:41] [i] Done\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("log", r!.Extension);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Colon_Heavy_Logs_Not_Yaml() {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try {
            File.WriteAllText(p, "2025-10-11 12:34: INFO: started\n2025-10-11 12:35: WARN: next\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.NotEqual("yml", r!.Extension);
        } finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void ReasonDetails_Populated_For_Json() {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".json");
        try {
            File.WriteAllText(p, "{\"a\":1,\"b\":2}");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("json", r!.Extension);
            Assert.False(string.IsNullOrEmpty(r!.ReasonDetails));
        } finally { if (File.Exists(p)) File.Delete(p); }
    }
    [Fact]
    public void PowerShell_Heuristic_Detected() {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try {
            File.WriteAllText(p, "#requires -Modules PSReadLine\nparam()\nWrite-Host 'Hello'\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("ps1", r!.Extension);
        } finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void PowerShell_With_Base64_Blob_Remains_Ps1()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".ps1");
        try
        {
            var b64 = System.Convert.ToBase64String(new byte[512]);
            File.WriteAllText(p, $"param()\n$blob = '{b64}'\nWrite-Host 'Hello'\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("ps1", r!.Extension);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Yaml_NoFrontMatter_Detected() {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try {
            File.WriteAllText(p, "name: test\nversion: 1\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("yml", r!.Extension);
        } finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Mail_Headers_Not_Misclassified_As_Yaml()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            File.WriteAllText(p, "From: alerts@example.com\nSubject: TierBridge alert\nContent-Type: text/plain; charset=utf-8\n\nBody\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("eml", r!.Extension);
            Assert.NotEqual("yml", r.Extension);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Http_Header_Dump_Not_Detected_As_Eml()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            File.WriteAllText(p, "HTTP/1.1 200 OK\nContent-Type: application/json\nContent-Length: 12\nServer: nginx\n\n{\"ok\":true}\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.NotEqual("eml", r!.Extension);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Markdown_Detected() {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try {
            File.WriteAllText(p, "# Title\nSome text\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("md", r!.Extension);
            Assert.Equal("text/markdown", r.MimeType);
        } finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Ndjson_Detected()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".ndjson");
        try
        {
            File.WriteAllText(p, "{\"a\":1}\n{\"b\":\"x\"}\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("ndjson", r!.Extension);
            Assert.Equal("application/x-ndjson", r.MimeType);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Jsonl_Detected_As_Ndjson()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".jsonl");
        try
        {
            File.WriteAllText(p, "{\"a\":1}\n{\"b\":\"x\"}\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("ndjson", r!.Extension);
            Assert.Equal("application/x-ndjson", r.MimeType);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Toml_Detected()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".toml");
        try
        {
            var txt = "title = \"TOML Example\"\n[owner]\nname = \"Tom\"\n";
            File.WriteAllText(p, txt);
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("toml", r!.Extension);
            Assert.Equal("application/toml", r.MimeType);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Ndjson_Malformed_NotDetected()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".ndjson");
        try
        {
            // Missing closing brace on second line
            File.WriteAllText(p, "{\"a\":1}\n{\"b\":\"x\"\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.NotEqual("ndjson", r!.Extension);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Toml_NestedTables_Detected()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".toml");
        try
        {
            var txt = "[database.settings]\nuser=\"sa\"\npassword=\"p@ss\"\n[products]\n[[products.item]]\nname=\"X\"\n";
            File.WriteAllText(p, txt);
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("toml", r!.Extension);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Json_Utf8Bom_Detected()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var bom = new byte[] { 0xEF, 0xBB, 0xBF };
            using (var fs = File.Create(p))
            {
                fs.Write(bom, 0, bom.Length);
                var txt = System.Text.Encoding.UTF8.GetBytes("{\"ok\":true}\n");
                fs.Write(txt, 0, txt.Length);
            }
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("json", r!.Extension);
            Assert.Equal("application/json", r.MimeType);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void VBScript_Heuristic_Detected() {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try {
            File.WriteAllText(p, "Dim x\nSet o = CreateObject(\"WScript.Shell\")\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("vbs", r!.Extension);
        } finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void VBScript_With_Long_Header_Detected()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".vbs");
        try
        {
            var sb = new System.Text.StringBuilder();
            for (int i = 0; i < 40; i++) sb.AppendLine("'" + new string('*', 70));
            sb.AppendLine("Set o = CreateObject(\"WScript.Shell\")");
            File.WriteAllText(p, sb.ToString());
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("vbs", r!.Extension);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void ShellScript_Heuristic_Detected() {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try {
            File.WriteAllText(p, "#!/bin/bash\nset -e\necho hi\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("sh", r!.Extension);
        } finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Batch_Heuristic_Detected() {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try {
            File.WriteAllText(p, "@echo off\r\nREM test\r\nset VAR=1\r\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("bat", r!.Extension);
        } finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void JavaScript_StrongCues_Uses_MediumConfidence()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            var js = "const fs = require('fs');\nmodule.exports = function(x) { return x + 1; }\n";
            File.WriteAllText(p, js);
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("js", r!.Extension);
            Assert.Equal("Medium", r.Confidence);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Python_StrongCues_Uses_MediumConfidence()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            var py = "import os\nclass App:\n    def run(self):\n        return True\nif __name__ == '__main__':\n    print('ok')\n";
            File.WriteAllText(p, py);
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("py", r!.Extension);
            Assert.Equal("Medium", r.Confidence);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Ruby_StrongCues_Uses_MediumConfidence()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            var rb = "module Demo\nclass App\n  def run\n    puts 'ok'\n  end\nend\nend\n";
            File.WriteAllText(p, rb);
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("rb", r!.Extension);
            Assert.Equal("Medium", r.Confidence);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Lua_StrongCues_Uses_MediumConfidence()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            var lua = "local function run()\n  if true then\n    return require('x')\n  end\nend\n";
            File.WriteAllText(p, lua);
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("lua", r!.Extension);
            Assert.Equal("Medium", r.Confidence);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Html_External_Links_Parsed()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".html");
        try
        {
            File.WriteAllText(p, "<html><head><script src=\"https://cdn.example.com/app.js\"></script></head><body><a href=\"http://example.com\">x</a><img src=\"//cdn.example.com/img.png\"></body></html>");
            var a = FileInspector.Analyze(p);
            Assert.NotNull(a);
            Assert.True((a.Flags & ContentFlags.HtmlHasExternalLinks) != 0);
            Assert.NotNull(a.References);
            Assert.Contains(a.References!, r => r.Kind == ReferenceKind.Url && (r.SourceTag ?? string.Empty).StartsWith("html:"));
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Log_With_Markdown_Like_Header_Is_Not_Markdown()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".log");
        try
        {
            File.WriteAllText(p, "# Fields: time level message\n2025-01-01 12:00:00 INFO started\n2025-01-01 12:01:00 ERROR failed\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("log", r!.Extension);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Comma_Delimited_Logs_Not_Classified_As_Csv()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            File.WriteAllText(p, "2025-01-01 00:00:00,INFO,Started\n2025-01-01 00:01:00,ERROR,Failed\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("log", r!.Extension);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Timestamped_Service_Log_With_Levels_Gets_Medium_Confidence_Log()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".log");
        try
        {
            File.WriteAllText(p,
                "2026-03-17T18:00:00 INFO Startup complete for worker C:\\TierBridge\\agent\\worker.exe\n" +
                "2026-03-17T18:00:01 WARN Fetching https://contoso.example/bootstrap.json\n" +
                "2026-03-17T18:00:02 WARN Fetching https://cdn.contoso.example/app.js for worker update\n" +
                "2026-03-17T18:00:03 ERROR Retry scheduled for \\\\fileserver\\drop\\package.zip\n");

            var r = FileInspector.Detect(p);

            Assert.NotNull(r);
            Assert.Equal("log", r!.Extension);
            Assert.Equal("Medium", r.Confidence);
            Assert.StartsWith("text:log-levels", r.Reason);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void PowerShell_Shebang_Minimal_Script_Detected()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".ps1");
        try
        {
            File.WriteAllText(p, "#!/usr/bin/env pwsh\nGet-ChildItem\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("ps1", r!.Extension);
            Assert.Equal("text/x-powershell", r.MimeType);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void PowerShell_VerbNoun_Function_Detected()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            File.WriteAllText(p, "function Get-Thing { param([string]$Name) Write-Output $Name }\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("ps1", r!.Extension);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void PowerShell_Pipeline_Detected()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            File.WriteAllText(p, "Get-Process | Where-Object { $_.Id -gt 4 }\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("ps1", r!.Extension);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void PowerShell_TypeAccelerators_Not_Ini()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            File.WriteAllText(p, "$folder = \"D:\\\\TierBridge\\\\Data\"\n$acl = Get-Acl $folder -Audit\n$rule = New-Object System.Security.AccessControl.FileSystemAuditRule(\"Everyone\", [System.Security.AccessControl.FileSystemRights]::CreateFiles -bor [System.Security.AccessControl.FileSystemRights]::WriteData, [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit, [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AuditFlags]::Success)\n$acl.AddAuditRule($rule)\nSet-Acl $folder $acl\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("ps1", r!.Extension);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void PowerShell_Module_Psm1_Detected()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".psm1");
        try
        {
            File.WriteAllText(p, "function Get-Thing { Write-Output 1 }\nExport-ModuleMember -Function Get-Thing\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("psm1", r!.Extension);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void PowerShell_Data_Psd1_Detected()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".psd1");
        try
        {
            File.WriteAllText(p, "@{ ModuleVersion = '1.0'; RootModule = 'My.psm1' }\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("psd1", r!.Extension);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void PowerShell_Data_Manifest_Content_Detected_Without_Psd1_Extension()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            File.WriteAllText(p, "@{\nRootModule = 'TierBridge.psm1'\nModuleVersion = '1.0.0'\nGUID = '11111111-1111-1111-1111-111111111111'\nFunctionsToExport = @('Get-Thing')\n}\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("psd1", r!.Extension);
            Assert.Equal("text/x-powershell", r.MimeType);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Markdown_With_PowerShell_Content_Stays_Markdown()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".md");
        try
        {
            File.WriteAllText(p, "# Doc\n\n```powershell\nGet-ChildItem\n```\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("md", r!.Extension);
            Assert.Equal("text/markdown", r.MimeType);
            Assert.NotNull(r.Alternatives);
            Assert.Contains(r.Alternatives!, a => string.Equals(a.Extension, "ps1", StringComparison.OrdinalIgnoreCase));
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Markdown_Heading_Cannot_Mask_Javascript_Content()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            File.WriteAllText(p, "# Notes\n\nconst fs = require('fs')\nmodule.exports = fs\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("js", r!.Extension);
            Assert.Equal("application/javascript", r.MimeType);
            Assert.True(r.IsDangerous);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Semicolon_Path_List_Not_Classified_As_Csv()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            File.WriteAllText(p, "PATH=C:\\Windows\\System32;C:\\Program Files\\TierBridge;D:\\Tools\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.NotEqual("csv", r!.Extension);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Ini_With_Dotted_Keys_Not_Classified_As_Toml()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            File.WriteAllText(p, "[General]\nlog.level=info\napp.mode=service\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("ini", r!.Extension);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Undeclared_Toml_With_Dotted_Table_Detected()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            File.WriteAllText(p, "[database.settings]\nports = [ 8001, 8002 ]\nuser = \"sa\"\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("toml", r!.Extension);
            Assert.Equal("application/toml", r.MimeType);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

    [Fact]
    public void Declared_Log_With_Low_Cues_Biased_To_Log()
    {
        var p = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".log");
        try
        {
            File.WriteAllText(p, "Only one line without timestamps or levels\n");
            var r = FileInspector.Detect(p);
            Assert.NotNull(r);
            Assert.Equal("log", r!.Extension);
        }
        finally { if (File.Exists(p)) File.Delete(p); }
    }

}
