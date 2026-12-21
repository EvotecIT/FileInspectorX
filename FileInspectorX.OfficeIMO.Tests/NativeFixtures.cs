using OfficeIMO;
using OfficeIMO.Excel;
using OfficeIMO.OpenDocument;
using OfficeIMO.PowerPoint;
using OfficeIMO.Rtf;
using OfficeIMO.Word;

namespace FileInspectorX.OfficeIMO.Tests;

/// <summary>Native owner APIs author synthetic inert inputs; the adapter remains the only reader under test.</summary>
internal static partial class NativeFixtures
{
    internal const string Text = "Canonical invoices describe quarterly revenue and measured operating costs.";
    internal static readonly byte[] Pixel = Convert.FromBase64String("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=");

    internal static byte[] Word()
    {
        using WordDocument document = WordDocument.Create();
        document.AddParagraph(Text);
        return document.ToBytes();
    }
    internal static byte[] WordHeading(string heading)
    {
        using WordDocument document = WordDocument.Create();
        document.AddHeading(heading, 1);
        return document.ToBytes();
    }
    internal static byte[] Excel()
    {
        using ExcelDocument document = ExcelDocument.Create();
        var sheet = document.AddSheet("Evidence");
        sheet.Cell(1, 1).Value("Header"); sheet.Cell(2, 1).Value(Text); sheet.Cell(3, 1).Formula("1+1");
        return document.ToBytes();
    }
    internal static byte[] ExcelStrings(int count)
    {
        using ExcelDocument document = ExcelDocument.Create();
        var sheet = document.AddSheet("Evidence");
        for (int index = 1; index <= count; index++) sheet.Cell(index, 1).Value("Unique string " + index);
        return document.ToBytes();
    }
    internal static byte[] PowerPoint()
    {
        using PowerPointDocument document = PowerPointDocument.Create();
        document.AddSlide().AddTextBox(Text, global::OfficeIMO.OfficeLength.Emus(100000), global::OfficeIMO.OfficeLength.Emus(100000), global::OfficeIMO.OfficeLength.Emus(6000000), global::OfficeIMO.OfficeLength.Emus(500000));
        return document.ToBytes();
    }
    internal static byte[] Odf(bool image = false)
    {
        OdtDocument document = OdtDocument.Create();
        document.Properties.Title = "Authored source title";
        var paragraph = document.AddParagraph(Text);
        if (image) paragraph.AddImage(Pixel, OfficeLength.Centimeters(1), OfficeLength.Centimeters(1), new OdtImageOptions { FileName = "pixel.png" });
        return document.ToBytes();
    }
    internal static byte[] Rtf(bool image = false)
    {
        RtfDocument document = RtfDocument.Create();
        var paragraph = document.AddParagraph(Text);
        if (image) paragraph.AddImage(Pixel);
        return document.ToBytes();
    }
}
