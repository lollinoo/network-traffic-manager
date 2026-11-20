using System.Xml.Linq;

namespace Ntm.Deployment.Tests;

public class SolutionLayoutTests
{
    // SPEC §16 dependency rules between product projects.
    public static TheoryData<string, string[]> AllowedReferences => new()
    {
        { "Ntm.Core", [] },
        { "Ntm.Contracts", [] },
        { "Ntm.Windows", ["Ntm.Core"] },
        { "Ntm.Service", ["Ntm.Contracts", "Ntm.Core", "Ntm.Windows"] },
        { "Ntm.Cli", ["Ntm.Core", "Ntm.Windows"] },
        { "Ntm.Ui", ["Ntm.Contracts"] },
    };

    [Theory]
    [MemberData(nameof(AllowedReferences))]
    public void Project_references_follow_the_layering(string project, string[] expected)
    {
        var csproj = XDocument.Load(RepoPaths.Combine("src", project, project + ".csproj"));
        var actual = csproj.Descendants("ProjectReference")
            .Select(r => Path.GetFileNameWithoutExtension(r.Attribute("Include")!.Value))
            .Order(StringComparer.Ordinal);

        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData("Ntm.Core", "net10.0")]
    [InlineData("Ntm.Contracts", "net10.0")]
    public void Portable_projects_target_plain_net10(string project, string tfm)
    {
        var csproj = XDocument.Load(RepoPaths.Combine("src", project, project + ".csproj"));

        Assert.Equal(tfm, csproj.Descendants("TargetFramework").Single().Value);
        Assert.Empty(csproj.Descendants("UseWPF"));
    }

    // SPEC §16: Core and Contracts stay portable, so no NuGet package may be pulled in.
    [Theory]
    [InlineData("Ntm.Core")]
    [InlineData("Ntm.Contracts")]
    public void Portable_projects_have_no_package_references(string project)
    {
        var csproj = XDocument.Load(RepoPaths.Combine("src", project, project + ".csproj"));

        Assert.Empty(csproj.Descendants("PackageReference"));
    }
}
