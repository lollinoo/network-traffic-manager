using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace Ntm.Deployment.Tests;

public static partial class AdmxTests
{
    private const string ProductKey = @"SOFTWARE\Policies\CompanyX\NetworkTrafficManager";

    private static readonly XNamespace Ns = "http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions";

    public static TheoryData<string> Cultures => new() { "en-US", "it-IT" };

    [Theory]
    [MemberData(nameof(Cultures))]
    public static void Every_admx_resource_reference_resolves(string culture)
    {
        var admx = LoadAdmx();
        var adml = LoadAdml(culture);

        var stringIds = adml.Descendants(Ns + "string").Select(e => (string)e.Attribute("id")!).ToList();
        Assert.Equal(stringIds.Count, stringIds.Distinct(StringComparer.Ordinal).Count());
        Assert.All(adml.Descendants(Ns + "string"), e => Assert.False(string.IsNullOrWhiteSpace(e.Value)));

        var presentations = adml.Descendants(Ns + "presentation").ToList();
        var presentationIds = presentations.Select(e => (string)e.Attribute("id")!).ToList();
        Assert.Equal(presentationIds.Count, presentationIds.Distinct(StringComparer.Ordinal).Count());

        var references = admx.Descendants().SelectMany(e => e.Attributes()).Select(a => a.Value)
            .Concat(admx.Descendants().Where(e => !e.HasElements).Select(e => e.Value))
            .SelectMany(v => ResourceReference().Matches(v).Select(m => (m.Groups["kind"].Value, m.Groups["id"].Value)))
            .Distinct()
            .ToList();
        Assert.NotEmpty(references);

        foreach (var (kind, id) in references)
        {
            Assert.Contains(id, kind == "string" ? stringIds : presentationIds);
        }

        // Presentation refIds must equal the element ids of the policy that references the presentation.
        foreach (var policy in admx.Descendants(Ns + "policy").Where(p => p.Attribute("presentation") is not null))
        {
            var presentationId = ResourceReference().Match((string)policy.Attribute("presentation")!).Groups["id"].Value;
            var presentation = Assert.Single(presentations, p => (string)p.Attribute("id")! == presentationId);
            var elementIds = policy.Element(Ns + "elements")!.Elements().Select(e => (string)e.Attribute("id")!).Order(StringComparer.Ordinal);
            var refIds = presentation.Elements().Select(e => (string)e.Attribute("refId")!).Order(StringComparer.Ordinal);
            Assert.Equal(elementIds, refIds);
        }

        // Every string in the table is used by the ADMX, apart from the adml-only display name/description.
        var referencedStrings = references.Where(r => r.Item1 == "string").Select(r => r.Item2).ToHashSet(StringComparer.Ordinal);
        Assert.Subset(stringIds.ToHashSet(StringComparer.Ordinal), referencedStrings);
        Assert.Empty(stringIds.Except(referencedStrings, StringComparer.Ordinal));
    }

    [Fact]
    public static void Cultures_define_the_same_string_ids()
    {
        var english = StringIds(LoadAdml("en-US"));
        var italian = StringIds(LoadAdml("it-IT"));

        Assert.Equal(english, italian);
    }

    [Fact]
    public static void Policies_are_machine_scoped_under_the_product_key()
    {
        var policies = LoadAdmx().Descendants(Ns + "policy").ToList();

        Assert.Equal(2, policies.Count);
        Assert.All(policies, p =>
        {
            Assert.Equal("Machine", (string)p.Attribute("class")!);
            Assert.Equal(ProductKey, (string)p.Attribute("key")!);
        });
    }

    [Fact]
    public static void Value_names_are_exactly_KillSwitch_and_MaxMode()
    {
        var policies = LoadAdmx().Descendants(Ns + "policy").ToList();

        var killSwitch = Assert.Single(policies, p => (string)p.Attribute("name")! == "KillSwitch");
        Assert.Equal("KillSwitch", (string)killSwitch.Attribute("valueName")!);
        Assert.Equal("1", (string)killSwitch.Element(Ns + "enabledValue")!.Element(Ns + "decimal")!.Attribute("value")!);
        Assert.Equal("0", (string)killSwitch.Element(Ns + "disabledValue")!.Element(Ns + "decimal")!.Attribute("value")!);

        var maxMode = Assert.Single(policies, p => (string)p.Attribute("name")! == "MaxMode");
        var mode = Assert.Single(maxMode.Descendants(Ns + "enum"));
        Assert.Equal("MaxMode", (string)mode.Attribute("valueName")!);
        Assert.Equal(
            ["DiagnosticsOnly", "ApprovedRoutes"],
            mode.Descendants(Ns + "string").Select(e => e.Value));

        Assert.Equal(
            ["KillSwitch", "MaxMode"],
            LoadAdmx().Descendants().Select(e => (string?)e.Attribute("valueName")).OfType<string>().Order(StringComparer.Ordinal));
    }

    private static string[] StringIds(XDocument adml) =>
        [.. adml.Descendants(Ns + "string").Select(e => (string)e.Attribute("id")!).Order(StringComparer.Ordinal)];

    private static XDocument LoadAdmx() =>
        XDocument.Load(RepoPaths.Combine("policies", "admx", "CompanyX.NetworkTrafficManager.admx"));

    private static XDocument LoadAdml(string culture) =>
        XDocument.Load(RepoPaths.Combine("policies", "admx", culture, "CompanyX.NetworkTrafficManager.adml"));

    [GeneratedRegex(@"\$\((?<kind>string|presentation)\.(?<id>[A-Za-z0-9_]+)\)")]
    private static partial Regex ResourceReference();
}
