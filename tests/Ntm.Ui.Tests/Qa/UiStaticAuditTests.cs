using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace Ntm.Ui.Tests.Qa;

// QA cycle 2: static audit of src/Ntm.Ui (XAML, resx, manifest, csproj, C# sources). Complements XamlStaticChecksTests,
// ResourceTests and ProjectBoundaryTests with edge cases they do not reach; reads files only.
public partial class UiStaticAuditTests
{
    private static readonly XNamespace Xaml = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static readonly string[] ActionableControls =
    [
        "Button", "RepeatButton", "ToggleButton", "CheckBox", "RadioButton", "ComboBox", "Slider", "Hyperlink",
        "Expander", "TabItem", "TabControl", "MenuItem", "ListView", "ListBox", "DataGrid", "TreeView",
    ];

    private static readonly string[] BrushProperties =
        ["Foreground", "Background", "BorderBrush", "Fill", "Stroke", "SelectionBrush", "CaretBrush", "Color"];

    private static readonly string[] BrushElements =
        ["SolidColorBrush", "LinearGradientBrush", "RadialGradientBrush", "ImageBrush", "DrawingBrush", "VisualBrush", "GradientStop", "Color"];

    private static readonly string[] EnglishWords =
    [
        "the", "and", "with", "not", "is", "are", "was", "for", "from", "failed", "error", "loading", "cancel", "running",
        "refresh", "retry", "unavailable", "please", "click", "open", "exit", "yes", "unknown",
    ];

    private static readonly string[] ItalianFunctionWords =
    [
        "il", "lo", "la", "i", "gli", "le", "un", "una", "di", "del", "della", "dei", "da", "dal", "in", "nel", "con", "per",
        "non", "tra", "fra", "su", "e", "è", "a", "al", "che", "sul", "si", "ha", "sono", "o", "ai", "alla", "delle", "dalla",
    ];

    public static TheoryData<string> XamlFiles() => [.. XamlRelativePaths()];

    public static TheoryData<string> CsFiles() =>
        [.. UiRepoRoot.UiFiles("*.cs").Where(f => !IsDesigner(f)).Select(Relative).Order(StringComparer.Ordinal)];

    public static TheoryData<string> AllUiFiles() =>
        [.. AllFiles().Select(Relative).Order(StringComparer.Ordinal)];

    // ---------- XAML: no free-text input ----------

    [Theory]
    [MemberData(nameof(XamlFiles))]
    public void Xaml_EditableControls_AreAbsentEvenInStylesAndTemplates(string path)
    {
        var doc = LoadXaml(path);
        string[] forbidden = ["TextBox", "RichTextBox", "PasswordBox", "AutoCompleteBox", "DatePicker"];

        var elements = doc.Descendants().Select(e => e.Name.LocalName).Where(n => forbidden.Contains(n, StringComparer.Ordinal));
        var targetTypes = doc.Descendants().Select(e => (string?)e.Attribute("TargetType") ?? string.Empty)
            .Where(t => forbidden.Any(f => t.EndsWith(f, StringComparison.Ordinal)));
        var editable = doc.Descendants().SelectMany(e => e.Attributes())
            .Where(a => (a.Name.LocalName == "IsEditable" && !a.Value.Equals("False", StringComparison.OrdinalIgnoreCase))
                     || (a.Name.LocalName == "IsReadOnly" && a.Value.Equals("False", StringComparison.OrdinalIgnoreCase)))
            .Select(a => a.ToString());
        var editSetters = doc.Descendants()
            .Where(e => e.Name.LocalName == "Setter"
                     && (string?)e.Attribute("Property") is "IsEditable" or "ComboBox.IsEditable" or "IsReadOnly" or "TextBoxBase.IsReadOnly")
            .Select(e => e.ToString());

        Assert.Empty(elements);
        Assert.Empty(targetTypes);
        Assert.Empty(editable);
        Assert.Empty(editSetters);
    }

    [Theory]
    [MemberData(nameof(XamlFiles))]
    public void Xaml_ComboBoxes_AreNeverEditable(string path)
    {
        var combos = LoadXaml(path).Descendants().Where(e => e.Name.LocalName == "ComboBox").ToList();

        Assert.All(
            combos,
            c => Assert.DoesNotContain(
                c.Attributes(),
                a => a.Name.LocalName == "IsEditable" && !a.Value.Equals("False", StringComparison.Ordinal)));
    }

    [Theory]
    [MemberData(nameof(CsFiles))]
    public void Cs_EditableControls_AreNeverCreatedInCode(string path)
    {
        var code = CodeOnly(path);

        Assert.DoesNotMatch(@"\bnew\s+(System\.Windows\.Controls\.)?(TextBox|RichTextBox|PasswordBox|DatePicker)\b", code);
        Assert.DoesNotMatch(@"\bIsEditable\s*=\s*true\b", code);
        Assert.DoesNotMatch(@"\bIsReadOnly\s*=\s*false\b", code);
    }

    // ---------- XAML: keyboard and screen reader reachability ----------

    [Theory]
    [MemberData(nameof(XamlFiles))]
    public void Xaml_ActionableControls_HaveANonBlankNameOrTextContent(string path)
    {
        var offenders = Actionable(LoadXaml(path))
            .Where(e => !HasNonBlankName(e) && !HasTextContent(e))
            .Select(Describe)
            .ToList();

        Assert.Empty(offenders);
    }

    [Theory]
    [MemberData(nameof(XamlFiles))]
    public void Xaml_AutomationNames_AreNeverBlankOrLiteral(string path)
    {
        var names = LoadXaml(path).Descendants().SelectMany(e => e.Attributes())
            .Where(a => a.Name.LocalName == "AutomationProperties.Name")
            .ToList();

        // a literal name would bypass Strings.resx (Italian only) and could not be reviewed with the other texts
        Assert.All(names, a => Assert.Matches(@"^\{(x:Static [A-Za-z]+:Strings\.\w+|Binding [^}]*)\}$", a.Value));
    }

    [Theory]
    [MemberData(nameof(XamlFiles))]
    public void Xaml_ActionableControls_AreReachableFromTheKeyboard(string path)
    {
        var doc = LoadXaml(path);
        var unreachable = Actionable(doc)
            .Where(e => e.Attributes().Any(a =>
                (a.Name.LocalName is "Focusable" or "IsTabStop" or "IsEnabled" && a.Value.Equals("False", StringComparison.OrdinalIgnoreCase))))
            .Select(Describe)
            .ToList();
        var tabStopSetters = doc.Descendants()
            .Where(e => e.Name.LocalName == "Setter"
                     && (string?)e.Attribute("Property") is "Focusable" or "IsTabStop" or "KeyboardNavigation.IsTabStop"
                     && ((string?)e.Attribute("Value") ?? string.Empty).Equals("False", StringComparison.OrdinalIgnoreCase))
            .Select(e => e.ToString())
            .ToList();

        Assert.Empty(unreachable);
        Assert.Empty(tabStopSetters);
    }

    [Theory]
    [MemberData(nameof(XamlFiles))]
    public void Xaml_ClickHandlersAndExternalLinks_AreAbsent(string path)
    {
        var attributes = LoadXaml(path).Descendants().SelectMany(e => e.Attributes()).Where(a => !a.IsNamespaceDeclaration).ToList();

        // views bind commands only (MVVM); no code-behind events and no UI-initiated network or shell navigation
        Assert.DoesNotContain(attributes, a => a.Name.LocalName is "Click" or "MouseDown" or "PreviewMouseDown" or "Loaded");
        Assert.DoesNotContain(attributes, a => a.Name.LocalName == "NavigateUri");
        Assert.DoesNotContain(attributes, a => Regex.IsMatch(a.Value, @"^\s*(https?|ftp|file)://", RegexOptions.IgnoreCase));
    }

    // ---------- XAML / C#: colours ----------

    [Theory]
    [MemberData(nameof(XamlFiles))]
    public void Xaml_BrushSetters_AndBrushElements_UseOnlySystemColourKeys(string path)
    {
        var doc = LoadXaml(path);

        var setters = doc.Descendants()
            .Where(e => e.Name.LocalName == "Setter"
                     && BrushProperties.Contains(((string?)e.Attribute("Property") ?? string.Empty).Split('.')[^1], StringComparer.Ordinal))
            .Select(e => (string?)e.Attribute("Value") ?? string.Empty)
            .Where(v => !SystemBrushKey().IsMatch(v)
                     && !v.StartsWith("{TemplateBinding", StringComparison.Ordinal)
                     && !v.StartsWith("{Binding", StringComparison.Ordinal)
                     && v != "Transparent")
            .ToList();
        var brushElements = doc.Descendants()
            .Where(e => BrushElements.Contains(e.Name.LocalName, StringComparer.Ordinal))
            .Select(e => e.Name.LocalName)
            .ToList();

        Assert.Empty(setters);
        Assert.Empty(brushElements);
    }

    [Theory]
    [MemberData(nameof(XamlFiles))]
    public void Xaml_SystemColourReferences_AreDynamicBrushKeysOnly(string path)
    {
        var text = File.ReadAllText(Abs(path));

        // a frozen {x:Static SystemColors.XBrush} or a ...Color would ignore a live switch to a contrast theme
        var references = Regex.Matches(text, @"x:Static\s+SystemColors\.(\w+)").Select(m => m.Groups[1].Value).ToList();
        Assert.All(references, r => Assert.EndsWith("BrushKey", r, StringComparison.Ordinal));
        Assert.Equal(
            references.Count,
            Regex.Count(text, @"\{DynamicResource\s+\{x:Static\s+SystemColors\.\w+BrushKey\}\}"));

        // no DynamicResource pointing anywhere but a system brush
        Assert.Equal(Regex.Count(text, @"\{DynamicResource\b"), references.Count);
    }

    [Theory]
    [MemberData(nameof(XamlFiles))]
    public void Xaml_StaticResourceReferences_ResolveToKeysDeclaredInTheUi(string path)
    {
        var declared = UiRepoRoot.UiFiles("*.xaml")
            .SelectMany(f => XDocument.Load(f).Descendants().Select(e => (string?)e.Attribute(Xaml + "Key")))
            .Where(k => k is not null)
            .ToHashSet(StringComparer.Ordinal);
        var used = Regex.Matches(File.ReadAllText(Abs(path)), @"\{StaticResource\s+(\w+)\}").Select(m => m.Groups[1].Value);

        Assert.All(used, k => Assert.Contains(k, declared));
    }

    [Theory]
    [MemberData(nameof(CsFiles))]
    public void Cs_Colours_AreNeverHardCoded(string path)
    {
        var code = CodeOnly(path);

        Assert.DoesNotMatch(@"\bColor\.From(Rgb|Argb|ScRgb|Values)\b", code);
        Assert.DoesNotMatch(@"\bColors\.\w+", code);
        Assert.DoesNotMatch(@"\bBrushes\.\w+", code);
        Assert.DoesNotMatch(@"\bnew\s+(SolidColorBrush|System\.Windows\.Media\.Color|LinearGradientBrush)\b", code);
        Assert.DoesNotMatch(@"System\.Drawing\.Color|\bColorTranslator\b|\bBrushConverter\b|\bColorConverter\b", code);
        Assert.DoesNotMatch("\"#[0-9A-Fa-f]{3,8}\"", code);
    }

    [Theory]
    [MemberData(nameof(CsFiles))]
    public void Cs_DateTimeFormats_ComeFromResxNeverLiterals(string path)
    {
        // Common_TimeFormat / Common_DateTimeFormat own the pattern; a literal would drift from the resource
        Assert.DoesNotMatch(@"""[^""\n]*(HH:mm|hh:mm|dd/MM|yyyy)[^""\n]*""", CodeOnly(path));
    }

    // ---------- Strings.resx <-> XAML/C# ----------

    [Theory]
    [MemberData(nameof(XamlFiles))]
    public void Xaml_StaticStringKeys_ExistInResx(string path)
    {
        var doc = LoadXaml(path);
        var prefix = doc.Root!.Attributes()
            .Where(a => a.IsNamespaceDeclaration && a.Value == "clr-namespace:Ntm.Ui.Resources")
            .Select(a => a.Name.LocalName)
            .SingleOrDefault();
        var text = File.ReadAllText(Abs(path));

        // every x:Static is either a system brush key or a Strings member; nothing else leaks in
        var statics = Regex.Matches(text, @"x:Static\s+([\w:.]+)").Select(m => m.Groups[1].Value).ToList();
        var strings = statics.Where(s => !s.StartsWith("SystemColors.", StringComparison.Ordinal)).ToList();
        if (strings.Count == 0)
        {
            return;
        }

        Assert.NotNull(prefix);
        var head = prefix + ":Strings.";
        Assert.All(strings, s => Assert.StartsWith(head, s, StringComparison.Ordinal));
        var keys = ResxKeys();
        Assert.All(strings.Select(s => s[head.Length..]), key => Assert.Contains(key, keys));
    }

    [Theory]
    [MemberData(nameof(CsFiles))]
    public void Cs_StringsMembersAndLiteralKeys_ExistInResx(string path)
    {
        var code = CodeOnly(path);
        var keys = ResxKeys();

        var members = Regex.Matches(code, @"\bStrings\.(\w+)").Select(m => m.Groups[1].Value)
            .Where(n => n is not ("ResourceManager" or "Culture"));
        Assert.All(members, m => Assert.Contains(m, keys));

        // string-keyed lookups (MessageCatalog.Format("Key", ...)) throw at runtime when the key is missing
        var literals = Regex.Matches(code, @"""((?:Common|Header|Tab|Footer|Main|Policy|Browser|Diagnostics|Interfaces|Support|Tray|Error|Dashboard)_[A-Za-z0-9]+)""")
            .Select(m => m.Groups[1].Value);
        Assert.All(literals, l => Assert.Contains(l, keys));
    }

    [Fact]
    public void ResxKeys_EveryNonDynamicKey_IsReferencedByXamlOrCode()
    {
        var corpus = string.Join(
            '\n',
            UiRepoRoot.UiFiles("*.xaml").Select(File.ReadAllText)
                .Concat(UiRepoRoot.UiFiles("*.cs").Where(f => !IsDesigner(f)).Select(f => StripComments(File.ReadAllText(f)))));

        // Code_*, State_* and Severity_* are resolved by MessageCatalog / StateLabels from enum names at runtime
        var unused = ResxKeys()
            .Where(k => !k.StartsWith("Code_", StringComparison.Ordinal)
                     && !k.StartsWith("State_", StringComparison.Ordinal)
                     && !k.StartsWith("Severity_", StringComparison.Ordinal))
            .Where(k => !Regex.IsMatch(corpus, $@"\bStrings\.{k}\b|""{k}"""))
            .Order(StringComparer.Ordinal)
            .ToList();

        Assert.True(unused.Count == 0, "Unreferenced Strings.resx keys: " + string.Join(", ", unused));
    }

    [Fact]
    public void ResxFile_RawXml_HasNoDuplicateKeysAndNoBlankOrPaddedValues()
    {
        var entries = RawResx();

        Assert.NotEmpty(entries);
        Assert.Equal(entries.Count, entries.Select(e => e.Key).Distinct(StringComparer.Ordinal).Count());
        Assert.Equal(entries.Count, entries.Select(e => e.Key).Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.All(entries, e => Assert.False(string.IsNullOrWhiteSpace(e.Value), e.Key));
        Assert.All(entries, e => Assert.Equal(e.Value.Trim(), e.Value));
    }

    [Fact]
    public void ResxFile_Values_AreInItalianNotEnglish()
    {
        foreach (var (key, value) in RawResx())
        {
            var words = Regex.Matches(value, @"[A-Za-zÀ-ÿ]+").Select(m => m.Value.ToLowerInvariant());
            var english = words.Where(w => EnglishWords.Contains(w, StringComparer.Ordinal)).ToList();
            Assert.True(english.Count == 0, $"{key} contains English word(s): {string.Join(',', english)}");
        }
    }

    [Fact]
    public void ResxFile_LongSentences_ContainItalianFunctionWords()
    {
        foreach (var (key, value) in RawResx().Where(e => Regex.Count(e.Value, @"\b[A-Za-zÀ-ÿ]{2,}\b") >= 6 && e.Value.Contains(' ', StringComparison.Ordinal)))
        {
            var words = Regex.Matches(value, @"[A-Za-zÀ-ÿ]+").Select(m => m.Value.ToLowerInvariant());
            Assert.True(words.Any(w => ItalianFunctionWords.Contains(w, StringComparer.Ordinal)), $"{key} does not read as Italian: {value}");
        }
    }

    [Fact]
    public void ResxFile_Values_HaveNoMojibakeApostropheAccentsOrPlaceholders()
    {
        foreach (var (key, value) in RawResx())
        {
            Assert.DoesNotMatch("Ã|Â|â€|�", value);
            // "perche'" / "puo'" typed instead of the accented letter
            Assert.False(Regex.IsMatch(value, @"\b\w*[aeiouAEIOU]'(\s|$|[.,;:])"), $"{key}: apostrophe used as accent: {value}");
            Assert.False(Regex.IsMatch(value, @"\b(TODO|TBD|FIXME|XXX|lorem|ipsum)\b|\?\?\?", RegexOptions.IgnoreCase), $"{key}: placeholder text: {value}");
        }
    }

    [Fact]
    public void ResxFile_FormatKeys_HaveContiguousPlaceholders()
    {
        foreach (var (key, value) in RawResx())
        {
            var indexes = Regex.Matches(value, @"\{(\d+)[^}]*\}")
                .Select(m => int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture))
                .Distinct()
                .Order()
                .ToList();

            Assert.Equal(Enumerable.Range(0, indexes.Count), indexes);
            if (key.EndsWith("Format", StringComparison.Ordinal) && !key.StartsWith("Common_", StringComparison.Ordinal))
            {
                Assert.NotEmpty(indexes);
            }

            // a brace that is not a placeholder would throw FormatException when the value reaches string.Format
            Assert.Equal(0, Regex.Replace(value, @"\{\d+[^}]*\}", string.Empty).Count(c => c is '{' or '}'));
        }
    }

    [Fact]
    public void ResxFile_AutomationNames_CarryNoAccessKeyMarker()
    {
        foreach (var (key, value) in RawResx().Where(e => e.Key.EndsWith("AutomationName", StringComparison.Ordinal)))
        {
            // an underscore access-key marker would be read out literally by narrators
            Assert.False(value.Contains('_', StringComparison.Ordinal), key);
        }
    }

    [Fact]
    public void Resources_OnlyTheNeutralItalianResxExists()
    {
        var resx = UiRepoRoot.UiFiles("*.resx").Select(Relative).ToList();

        Assert.Equal([Path.Combine("src", "Ntm.Ui", "Resources", "Strings.resx")], resx);
    }

    // ---------- manifest and project ----------

    [Fact]
    public void Manifest_ParsedAsXml_IsAsInvokerAndPerMonitorV2()
    {
        var manifest = XDocument.Load(Path.Combine(UiRepoRoot.UiDir, "app.manifest"));

        var level = manifest.Descendants().Single(e => e.Name.LocalName == "requestedExecutionLevel");
        Assert.Equal("asInvoker", (string?)level.Attribute("level"));
        Assert.Equal("false", (string?)level.Attribute("uiAccess"));

        var awareness = manifest.Descendants().Single(e => e.Name.LocalName == "dpiAwareness");
        Assert.Equal("PerMonitorV2", awareness.Value.Split(',')[0].Trim());
        // the legacy fallback must not downgrade the awareness on Windows 10 1607 and earlier hosts
        var legacy = manifest.Descendants().Single(e => e.Name.LocalName == "dpiAware");
        Assert.Equal("true/pm", legacy.Value.Trim());
        Assert.DoesNotContain(manifest.Descendants(), e => e.Name.LocalName == "autoElevate");
    }

    [Fact]
    public void Manifest_DeclaresWindows10Support_AndIsTheOnlyManifestWiredIntoTheCsproj()
    {
        var manifest = File.ReadAllText(Path.Combine(UiRepoRoot.UiDir, "app.manifest"));
        var csproj = XDocument.Load(Path.Combine(UiRepoRoot.UiDir, "Ntm.Ui.csproj"));

        Assert.Contains("{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}", manifest, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("app.manifest", csproj.Descendants("ApplicationManifest").Single().Value);
        Assert.Empty(csproj.Descendants("NoWin32Manifest"));
        Assert.Single(UiRepoRoot.UiFiles("*.manifest"));
        Assert.Empty(UiRepoRoot.UiFiles("*.rc"));
    }

    [Fact]
    public void Csproj_ProjectReferences_AreExactlyContracts_AndNoSourceIsLinkedFromOtherProjects()
    {
        var csproj = XDocument.Load(Path.Combine(UiRepoRoot.UiDir, "Ntm.Ui.csproj"));

        var references = csproj.Descendants("ProjectReference").Select(e => (string?)e.Attribute("Include")).ToList();
        Assert.Equal([@"..\Ntm.Contracts\Ntm.Contracts.csproj"], references);
        Assert.Empty(csproj.Descendants("Reference"));
        Assert.Empty(csproj.Descendants("Import"));
        var linked = csproj.Descendants("Compile").Concat(csproj.Descendants("Content")).Concat(csproj.Descendants("EmbeddedResource"))
            .Select(e => (string?)e.Attribute("Include") ?? (string?)e.Attribute("Update") ?? string.Empty);
        Assert.DoesNotContain(linked, i => i.Contains("..", StringComparison.Ordinal));
    }

    [Fact]
    public void Csproj_Packages_AreOnlyTheMvvmToolkitAndTheTrayIcon()
    {
        var csproj = XDocument.Load(Path.Combine(UiRepoRoot.UiDir, "Ntm.Ui.csproj"));

        var packages = csproj.Descendants("PackageReference").Select(e => (string?)e.Attribute("Include")).Order(StringComparer.Ordinal);

        Assert.Equal(["CommunityToolkit.Mvvm", "H.NotifyIcon.Wpf"], packages);
        // central package management: no version pinned in the project itself
        Assert.DoesNotContain(csproj.Descendants("PackageReference"), e => e.Attribute("Version") is not null);
    }

    [Theory]
    [MemberData(nameof(CsFiles))]
    public void Cs_Usings_NeverPullInCoreWindowsServiceOrCliNamespaces(string path)
    {
        var code = CodeOnly(path);

        Assert.DoesNotMatch(@"\b(using|namespace)\s+(static\s+)?Ntm\.(Core|Windows|Service|Cli)\b", code);
        Assert.DoesNotMatch(@"\bNtm\.(Core|Windows|Service|Cli)\.\w+", code);
    }

    // ---------- ReloadPolicy: no admin operation reachable from the UI ----------

    [Theory]
    [MemberData(nameof(AllUiFiles))]
    public void UiFile_ExecutableContent_NeverReferencesReloadPolicy(string path)
    {
        var content = path.EndsWith(".cs", StringComparison.Ordinal) ? CodeOnly(path)
            : path.EndsWith(".xaml", StringComparison.Ordinal) ? Regex.Replace(File.ReadAllText(Abs(path)), "<!--.*?-->", string.Empty, RegexOptions.Singleline)
            : File.ReadAllText(Abs(path));

        // any spelling: ReloadPolicy, reload_policy, reload-policy, "reload policy"
        Assert.DoesNotMatch(@"(?i)reload[\s_\-]?policy", content);
    }

    [Fact]
    public void UiFiles_Scan_FindsTheExpectedSourceSet()
    {
        var files = AllFiles().Select(Relative).ToList();

        Assert.Contains(files, f => f.EndsWith("Strings.resx", StringComparison.Ordinal));
        Assert.Contains(files, f => f.EndsWith("app.manifest", StringComparison.Ordinal));
        Assert.Contains(files, f => f.EndsWith("Ntm.Ui.csproj", StringComparison.Ordinal));
        Assert.Contains(files, f => f.EndsWith("NtmPipeClient.cs", StringComparison.Ordinal));
        Assert.True(files.Count(f => f.EndsWith(".xaml", StringComparison.Ordinal)) >= 8);
        Assert.DoesNotContain(files, f => f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal));
    }

    // ---------- helpers ----------

    [GeneratedRegex(@"^\{DynamicResource \{x:Static SystemColors\.\w+BrushKey\}\}$")]
    private static partial Regex SystemBrushKey();

    private static IEnumerable<string> AllFiles() =>
        Directory.EnumerateFiles(UiRepoRoot.UiDir, "*", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
                     && !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .Where(f => Path.GetExtension(f) is ".cs" or ".xaml" or ".resx" or ".csproj" or ".manifest" or ".props" or ".targets" or ".json" or ".md" or ".txt")
            .Where(f => !IsDesigner(f));

    private static bool IsDesigner(string file) => file.EndsWith("Strings.Designer.cs", StringComparison.Ordinal);

    private static string Relative(string file) => Path.GetRelativePath(UiRepoRoot.Root, file);

    private static string Abs(string relative) => Path.Combine(UiRepoRoot.Root, relative);

    private static IEnumerable<string> XamlRelativePaths() =>
        UiRepoRoot.UiFiles("*.xaml").Select(Relative).Order(StringComparer.Ordinal);

    private static XDocument LoadXaml(string relative) => XDocument.Load(Abs(relative), LoadOptions.SetLineInfo);

    private static string StripComments(string code) =>
        Regex.Replace(code, @"/\*.*?\*/|(?<![:""])//[^\r\n]*", string.Empty, RegexOptions.Singleline);

    private static string CodeOnly(string relative) => StripComments(File.ReadAllText(Abs(relative)));

    private static IEnumerable<XElement> Actionable(XDocument doc) =>
        doc.Descendants().Where(e => ActionableControls.Contains(e.Name.LocalName, StringComparer.Ordinal));

    private static bool HasNonBlankName(XElement e) =>
        e.Attributes().Any(a => a.Name.LocalName == "AutomationProperties.Name" && !string.IsNullOrWhiteSpace(a.Value));

    private static bool HasTextContent(XElement e) =>
        e.Attributes().Any(a => a.Name.LocalName is "Content" or "Header" or "Text" && !string.IsNullOrWhiteSpace(a.Value))
        || e.Nodes().OfType<XText>().Any(t => !string.IsNullOrWhiteSpace(t.Value));

    private static string Describe(XElement e) => $"{e.Name.LocalName} at line {((IXmlLineInfo)e).LineNumber}";

    private static HashSet<string> ResxKeys() => RawResx().Select(e => e.Key).ToHashSet(StringComparer.Ordinal);

    private static List<KeyValuePair<string, string>> RawResx() =>
        [.. XDocument.Load(Path.Combine(UiRepoRoot.UiDir, "Resources", "Strings.resx")).Root!.Elements("data")
            .Select(d => new KeyValuePair<string, string>((string)d.Attribute("name")!, (string?)d.Element("value") ?? string.Empty))];
}
