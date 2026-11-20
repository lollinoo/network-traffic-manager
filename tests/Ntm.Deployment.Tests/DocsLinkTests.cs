using System.Text.RegularExpressions;

namespace Ntm.Deployment.Tests;

public partial class DocsLinkTests
{
    private static readonly string[] RequiredDocs =
    [
        "README.md",
        "docs/THREAT-MODEL.md",
        "docs/DEPLOYMENT.md",
        "docs/OPERATIONS-RUNBOOK.md",
        "docs/adr/ADR-001-dotnet10-wpf-win11.md",
        "docs/adr/ADR-002-ui-service-separation-local-ipc.md",
        "docs/adr/ADR-003-diagnostics-only-default-kill-switch.md",
        "docs/adr/ADR-004-approved-routes-g0-gated.md",
        "docs/adr/ADR-005-explicit-browser-proxy.md",
        "docs/adr/ADR-006-no-wfp-driver-in-mvp.md",
        "docs/adr/ADR-007-msi-gpo-per-machine-distribution.md",
        "docs/adr/ADR-008-ipv4-route-module-ipv6-monitored.md",
    ];

    [Fact]
    public void Required_docs_exist()
    {
        var missing = RequiredDocs.Where(d => !File.Exists(RepoPaths.Combine(d.Split('/')))).ToList();

        Assert.True(missing.Count == 0, "Missing doc files: " + string.Join(", ", missing));
    }

    [Fact]
    public void Relative_markdown_links_resolve()
    {
        var files = new List<string> { RepoPaths.Combine("README.md") };
        files.AddRange(Directory.EnumerateFiles(RepoPaths.Combine("docs"), "*.md", SearchOption.AllDirectories));

        var broken = new List<string>();
        foreach (var file in files.Where(File.Exists))
        {
            var dir = Path.GetDirectoryName(file)!;
            var text = File.ReadAllText(file);
            foreach (Match match in LinkTarget().Matches(text))
            {
                var target = match.Groups["target"].Value;
                if (IsExternalOrAnchor(target))
                {
                    continue;
                }

                var hash = target.IndexOf('#', StringComparison.Ordinal);
                var path = Uri.UnescapeDataString(hash < 0 ? target : target[..hash]);
                var full = Path.GetFullPath(Path.Combine(dir, path.Replace('/', Path.DirectorySeparatorChar)));
                if (!File.Exists(full) && !Directory.Exists(full))
                {
                    broken.Add($"{Path.GetRelativePath(RepoPaths.Root, file)}: ]({target})");
                }
            }
        }

        Assert.True(broken.Count == 0, "Broken relative links:" + Environment.NewLine + string.Join(Environment.NewLine, broken));
    }

    private static bool IsExternalOrAnchor(string target) =>
        target.StartsWith('#')
        || target.StartsWith("http:", StringComparison.OrdinalIgnoreCase)
        || target.StartsWith("https:", StringComparison.OrdinalIgnoreCase)
        || target.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase);

    [GeneratedRegex(@"\]\(\s*<?(?<target>[^)\s>]+)>?(?:\s+""[^""]*"")?\s*\)")]
    private static partial Regex LinkTarget();
}
