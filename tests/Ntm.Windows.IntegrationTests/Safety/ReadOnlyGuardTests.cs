using Ntm.Windows.IntegrationTests.TestSupport;

namespace Ntm.Windows.IntegrationTests.Safety;

// NFR-08: product code never writes routes, event-log sources or registry outside the one sanctioned writer.
public class ReadOnlyGuardTests
{
    private const string IpHlpApiWriteFile = "src/Ntm.Windows/Interop/IpHlpApi.Write.cs";
    private const string NativeWriterFile = "src/Ntm.Windows/Routing/NativeRouteTableWriter.cs";

    private static readonly string[] ForbiddenProductTokens =
    [
        "netsh", "route add", "route delete", "Set-Net", "New-NetRoute", "CreateEventSource", ".SetCategory(",
    ];

    [Fact]
    public void NativeRouteWriteApis_InSrc_OnlyInIpHlpApiWriteFile()
    {
        // The imports live in IpHlpApi.Write.cs; the one sanctioned writer calls them through IpHlpApiWrite.
        var offenders = Find(["src"], ["*.cs", "*.ps1"], ["CreateIpForwardEntry2", "DeleteIpForwardEntry2"])
            .Where(f => f != IpHlpApiWriteFile && f != NativeWriterFile);

        Assert.Empty(offenders);
    }

    [Fact]
    public void IpHlpApiWriteClass_InRepo_OnlyUsedByNativeRouteTableWriter()
    {
        var offenders = Find(["src", "tests"], ["*.cs", "*.ps1"], ["IpHlpApiWrite."])
            .Where(f => f != NativeWriterFile && f != GuardFile);

        Assert.Empty(offenders);
    }

    [Fact]
    public void NativeRouteTableWriter_InTests_NeverReferencedExceptGuard()
    {
        var offenders = Find(["tests"], ["*.cs", "*.ps1"], ["NativeRouteTableWriter"])
            .Where(f => f != GuardFile);

        Assert.Empty(offenders);
    }

    [Fact]
    public void NativeRouteTableWriter_InSrc_OnlyInOwnFileAndServiceComposition()
    {
        string[] allowed =
        [
            NativeWriterFile,
            "src/Ntm.Service/Hosting/ServiceCompositionRoot.cs",
            "src/Ntm.Service/Program.cs",
        ];

        var offenders = Find(["src"], ["*.cs", "*.ps1"], ["NativeRouteTableWriter"])
            .Where(f => !allowed.Contains(f));

        Assert.Empty(offenders);
    }

    [Fact]
    public void ForbiddenWriteTokens_InSrcAndScripts_Absent()
    {
        var offenders = Find(["src", "scripts"], ["*.cs", "*.ps1"], ForbiddenProductTokens);

        Assert.Empty(offenders);
    }

    [Fact]
    public void RegistryWrites_InWindowsAndCliProjects_Absent()
    {
        var offenders = Find(["src/Ntm.Windows", "src/Ntm.Cli"], ["*.cs"], ["RegistryKey.CreateSubKey", ".SetValue("]);

        Assert.Empty(offenders);
    }

    private const string GuardFile = "tests/Ntm.Windows.IntegrationTests/Safety/ReadOnlyGuardTests.cs";

    // Repo-relative (forward slash) paths of files under the given roots that contain any token.
    private static List<string> Find(string[] roots, string[] patterns, string[] tokens)
    {
        var hits = new List<string>();
        foreach (var root in roots)
        {
            var rootPath = RepoRoot.Combine(root);
            if (!Directory.Exists(rootPath))
            {
                continue;
            }

            foreach (var pattern in patterns)
            {
                foreach (var file in Directory.EnumerateFiles(rootPath, pattern, SearchOption.AllDirectories))
                {
                    var relative = System.IO.Path.GetRelativePath(RepoRoot.Path, file).Replace(System.IO.Path.DirectorySeparatorChar, '/');
                    if (IsBuildOutput(relative))
                    {
                        continue;
                    }

                    var text = string.Join('\n', File.ReadLines(file).Where(l => !IsCommentLine(l)));
                    if (tokens.Any(t => text.Contains(t, StringComparison.OrdinalIgnoreCase)))
                    {
                        hits.Add(relative);
                    }
                }
            }
        }

        return hits;
    }

    // Whole-line comments (// in C#, # in PowerShell) may mention the forbidden words; code may not.
    private static bool IsCommentLine(string line)
    {
        var trimmed = line.TrimStart();
        return trimmed.StartsWith("//", StringComparison.Ordinal) || trimmed.StartsWith('#');
    }

    private static bool IsBuildOutput(string relativePath) =>
        relativePath.Split('/').Any(s => s is "bin" or "obj");
}
