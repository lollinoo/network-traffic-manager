using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace Ntm.Ui.Tests;

// Locates the repository root and the UI sources; shared with ProjectBoundaryTests.
internal static class UiRepoRoot
{
    public static string Root { get; } = FindRoot();

    public static string UiDir => Path.Combine(Root, "src", "Ntm.Ui");

    // Every source file of the UI project, excluding build output.
    public static IEnumerable<string> UiFiles(string pattern) =>
        Directory.EnumerateFiles(UiDir, pattern, SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
                     && !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal));

    private static string FindRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "NetworkTrafficManager.sln")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException("Repository root (NetworkTrafficManager.sln) not found.");
    }
}

// Text/XML scan of every XAML file: no free-text host input, no hard-coded colours, accessible names, no literal strings.
public class XamlStaticChecksTests
{
    private static readonly string[] BrushAttributes =
        ["Foreground", "Background", "BorderBrush", "Fill", "Stroke", "Color", "SelectionBrush", "CaretBrush"];

    private static readonly string[] TextAttributes = ["Text", "Content", "Header", "Title", "ToolTip"];

    private static readonly string[] TextElements = ["TextBlock", "Button", "Label", "Run", "TabItem", "MenuItem"];

    public static TheoryData<string> XamlFiles() => [.. XamlPaths()];

    private static IEnumerable<string> XamlPaths() =>
        UiRepoRoot.UiFiles("*.xaml").Order(StringComparer.Ordinal).Select(f => Path.GetRelativePath(UiRepoRoot.Root, f));

    private static XDocument Load(string relativePath) =>
        XDocument.Load(Path.Combine(UiRepoRoot.Root, relativePath), LoadOptions.PreserveWhitespace);

    private static string Local(XElement e) => e.Name.LocalName;

    // "TextBlock.Style" style property elements are not controls.
    private static IEnumerable<XElement> Controls(XDocument doc, params string[] names) =>
        doc.Descendants().Where(e => names.Contains(Local(e), StringComparer.Ordinal));

    private static bool HasName(XElement e) =>
        e.Attributes().Any(a => a.Name.LocalName == "AutomationProperties.Name" && a.Value.Length > 0);

    private static bool IsTemplated(XElement e) =>
        e.Ancestors().Any(a => Local(a) is "DataTemplate" or "ControlTemplate" or "Style");

    [Fact]
    public void XamlFiles_Scan_FindsTheShellAndAllScreens()
    {
        var files = XamlPaths().ToList();

        Assert.Contains(files, f => f.EndsWith("App.xaml", StringComparison.Ordinal));
        Assert.Contains(files, f => f.EndsWith("MainWindow.xaml", StringComparison.Ordinal));
        Assert.Contains(files, f => f.EndsWith("Styles.xaml", StringComparison.Ordinal));
        Assert.True(files.Count(f => f.Contains("View.xaml", StringComparison.Ordinal)) >= 6);
    }

    [Theory]
    [MemberData(nameof(XamlFiles))]
    public void Xaml_FreeTextControls_AreAbsent(string path)
    {
        var text = File.ReadAllText(Path.Combine(UiRepoRoot.Root, path));

        Assert.DoesNotMatch(@"\b(TextBox|RichTextBox|PasswordBox)\b", text);
        Assert.DoesNotMatch(@"IsEditable\s*=\s*""True""", text);
    }

    [Theory]
    [MemberData(nameof(XamlFiles))]
    public void Xaml_Colours_OnlyComeFromSystemColors(string path)
    {
        var text = File.ReadAllText(Path.Combine(UiRepoRoot.Root, path));
        Assert.DoesNotMatch(@"#[0-9A-Fa-f]{3,8}\b", text);
        Assert.DoesNotContain("Brushes.", text, StringComparison.Ordinal);
        Assert.DoesNotContain("ThemeMode", text, StringComparison.Ordinal);
        Assert.DoesNotContain("FocusVisualStyle=\"{x:Null}\"", text, StringComparison.Ordinal);

        var offenders = XDocument.Parse(text).Descendants()
            .SelectMany(e => e.Attributes())
            .Where(a => BrushAttributes.Contains(a.Name.LocalName, StringComparer.Ordinal)
                     && !a.Value.StartsWith("{DynamicResource {x:Static SystemColors.", StringComparison.Ordinal)
                     && !a.Value.StartsWith("{Binding", StringComparison.Ordinal)
                     && a.Value != "Transparent")
            .Select(a => $"{a.Name.LocalName}=\"{a.Value}\"")
            .ToList();

        Assert.Empty(offenders);
    }

    [Theory]
    [MemberData(nameof(XamlFiles))]
    public void Xaml_InteractiveAndStatusElements_HaveAutomationName(string path)
    {
        var doc = Load(path);

        var missing = Controls(doc, "Button", "TabItem", "MenuItem", "TabControl", "ListView", "ListBox", "DataGrid")
            .Where(e => !HasName(e))
            .Select(e => Local(e))
            .ToList();

        // A status TextBlock is one whose text is data bound outside any template.
        var status = Controls(doc, "TextBlock")
            .Where(e => !IsTemplated(e)
                     && e.Attribute("Text") is { } t
                     && t.Value.StartsWith("{Binding", StringComparison.Ordinal)
                     && !HasName(e))
            .Select(e => e.Attribute("Text")!.Value)
            .ToList();

        Assert.Empty(missing);
        Assert.Empty(status);
    }

    [Fact]
    public void AppXaml_Lifetime_IsExplicitShutdownWithoutStartupUriAndMergesStyles()
    {
        var text = File.ReadAllText(Path.Combine(UiRepoRoot.UiDir, "App.xaml"));

        Assert.Contains("ShutdownMode=\"OnExplicitShutdown\"", text, StringComparison.Ordinal);
        Assert.DoesNotContain("StartupUri", text, StringComparison.Ordinal);
        Assert.Contains("Themes/Styles.xaml", text, StringComparison.Ordinal);
    }

    [Fact]
    public void MainWindow_HeaderAndStatusLine_AreLivePolite()
    {
        var doc = Load(Path.Combine("src", "Ntm.Ui", "Shell", "MainWindow.xaml"));

        var live = Controls(doc, "TextBlock")
            .Count(e => e.Attributes().Any(a => a.Name.LocalName == "AutomationProperties.LiveSetting" && a.Value == "Polite"));

        // VPN, Rete X, Servizio, Policy and the footer status line
        Assert.Equal(5, live);
    }

    [Theory]
    [MemberData(nameof(XamlFiles))]
    public void Xaml_UserVisibleText_ComesFromStringsResources(string path)
    {
        var doc = Load(path);

        var literalAttributes = doc.Descendants()
            .SelectMany(e => e.Attributes())
            .Where(a => TextAttributes.Contains(a.Name.LocalName, StringComparer.Ordinal)
                     && !a.Value.StartsWith('{'))
            .Select(a => $"{a.Name.LocalName}=\"{a.Value}\"")
            .ToList();

        var literalContent = doc.Descendants()
            .Where(e => TextElements.Contains(Local(e), StringComparer.Ordinal))
            .SelectMany(e => e.Nodes().OfType<XText>())
            .Where(t => !string.IsNullOrWhiteSpace(t.Value))
            .Select(t => t.Value.Trim())
            .ToList();

        Assert.Empty(literalAttributes);
        Assert.Empty(literalContent);
    }

    [Theory]
    [MemberData(nameof(XamlFiles))]
    public void Xaml_CodeBehind_ContainsOnlyInitializeComponent(string path)
    {
        if (!path.Contains($"{Path.DirectorySeparatorChar}Views{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
        {
            return;
        }

        var code = File.ReadAllText(Path.Combine(UiRepoRoot.Root, path + ".cs"));
        var statements = Regex.Matches(code, @"\w+\(\);").Select(m => m.Value).ToList();

        Assert.Equal(["InitializeComponent();"], statements);
    }
}
