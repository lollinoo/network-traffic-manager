using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Ntm.Deployment.Tests.Qa;

// QA (cycle 2, M8): static checks of README, docs, CI workflow and the support collection script.
// Text based except the explicitly Integration-tagged tests, which only parse the script (AST) or
// run it against a temp folder; the script itself is read-only by contract.
public partial class DocsCiScriptTests
{
    private static readonly string ScriptPath = RepoPaths.Combine("scripts", "Collect-NtmDiagnostics.ps1");
    private static readonly string CiPath = RepoPaths.Combine(".github", "workflows", "ci.yml");

    // ---------------------------------------------------------------- helpers

    private static IEnumerable<string> MarkdownFiles()
    {
        yield return RepoPaths.Combine("README.md");
        foreach (var f in Directory.EnumerateFiles(RepoPaths.Combine("docs"), "*.md", SearchOption.AllDirectories))
        {
            yield return f;
        }
    }

    public static TheoryData<string> AdrFiles()
    {
        var data = new TheoryData<string>();
        foreach (var f in Directory.EnumerateFiles(RepoPaths.Combine("docs", "adr"), "ADR-*.md").Order(StringComparer.Ordinal))
        {
            data.Add(Path.GetFileName(f));
        }

        return data;
    }

    private static string Rel(string full) => Path.GetRelativePath(RepoPaths.Root, full).Replace('\\', '/');

    // Lines outside fenced code blocks.
    private static List<string> ProseLines(string text)
    {
        var result = new List<string>();
        var fenced = false;
        foreach (var line in text.Split('\n'))
        {
            if (line.TrimStart().StartsWith("```", StringComparison.Ordinal))
            {
                fenced = !fenced;
                continue;
            }

            if (!fenced)
            {
                result.Add(line.TrimEnd('\r'));
            }
        }

        return result;
    }

    // GitHub heading slugs, with the -1/-2 suffix for duplicates.
    private static HashSet<string> HeadingSlugs(string text)
    {
        var slugs = new HashSet<string>(StringComparer.Ordinal);
        var seen = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var line in ProseLines(text))
        {
            var m = HeadingLine().Match(line);
            if (!m.Success)
            {
                continue;
            }

            var slug = Slug(m.Groups["t"].Value);
            if (seen.TryGetValue(slug, out var n))
            {
                seen[slug] = n + 1;
                slug = slug + "-" + n.ToString(CultureInfo.InvariantCulture);
            }
            else
            {
                seen[slug] = 1;
            }

            slugs.Add(slug);
        }

        return slugs;
    }

    private static string Slug(string heading)
    {
        var sb = new StringBuilder();
        foreach (var c in heading.Trim().ToLowerInvariant())
        {
            if (char.IsLetterOrDigit(c) || c is '-' or '_')
            {
                sb.Append(c);
            }
            else if (c == ' ')
            {
                sb.Append('-');
            }
        }

        return sb.ToString();
    }

    [GeneratedRegex(@"^#{1,6}\s+(?<t>.+?)\s*#*\s*$")]
    private static partial Regex HeadingLine();

    [GeneratedRegex(@"\]\(\s*<?(?<target>[^)\s>]+)>?(?:\s+""[^""]*"")?\s*\)")]
    private static partial Regex LinkTarget();

    [GeneratedRegex(@"`([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)`")]
    private static partial Regex CodeToken();

    private static string Ci() => File.ReadAllText(CiPath);

    // A workflow step block: from "      - " to the next step.
    private static List<string> CiSteps()
    {
        var steps = new List<string>();
        StringBuilder? cur = null;
        foreach (var line in Ci().Split('\n').Select(l => l.TrimEnd('\r')))
        {
            if (line.StartsWith("      - ", StringComparison.Ordinal))
            {
                if (cur is not null)
                {
                    steps.Add(cur.ToString());
                }

                cur = new StringBuilder();
            }
            else if (cur is not null && !line.StartsWith("      ", StringComparison.Ordinal) && line.Length > 0)
            {
                steps.Add(cur.ToString());
                cur = null;
            }

            cur?.AppendLine(line);
        }

        if (cur is not null)
        {
            steps.Add(cur.ToString());
        }

        return steps;
    }

    private static string StepContaining(string needle) =>
        CiSteps().SingleOrDefault(s => s.Contains(needle, StringComparison.Ordinal))
        ?? throw new Xunit.Sdk.XunitException("No single CI step contains: " + needle);

    private static string ScriptCode()
    {
        var text = File.ReadAllText(ScriptPath);
        text = BlockComment().Replace(text, string.Empty);
        return string.Join('\n', text.Split('\n').Where(l => !l.TrimStart().StartsWith('#')));
    }

    [GeneratedRegex(@"<#.*?#>", RegexOptions.Singleline)]
    private static partial Regex BlockComment();

    private static string PowerShellExe() =>
        Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");

    private static string Q(string s) => "'" + s.Replace("'", "''", StringComparison.Ordinal) + "'";

    private static async Task<(int Exit, string Out, string Err)> RunPowerShellAsync(string command, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(PowerShellExe())
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-Command");
        psi.ArgumentList.Add(command);

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromMinutes(3));
        using var p = Process.Start(psi)!;
        var stdout = p.StandardOutput.ReadToEndAsync(cts.Token);
        var stderr = p.StandardError.ReadToEndAsync(cts.Token);
        try
        {
            await p.WaitForExitAsync(cts.Token);
        }
        catch (OperationCanceledException)
        {
            p.Kill(entireProcessTree: true);
            throw;
        }

        return (p.ExitCode, await stdout, await stderr);
    }

    // Runs the script text as a scriptblock: no execution-policy change is needed.
    private static string RunScriptCommand(string args) =>
        "$t = Get-Content -Raw -LiteralPath " + Q(ScriptPath) + "; & ([scriptblock]::Create($t)) " + args;

    private static string NewTempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "ntm-qa-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    // ---------------------------------------------------------------- markdown: anchors, fences, paths

    [Theory]
    [InlineData("Status", "status")]
    [InlineData("0. What is being deployed", "0-what-is-being-deployed")]
    [InlineData("4. ADMX in the Central Store: `KillSwitch` and `MaxMode`", "4-admx-in-the-central-store-killswitch-and-maxmode")]
    [InlineData("5.1 Blocked (`ROUTE_CONFLICT`, `ENFORCEMENT_SUSPECTED`)", "51-blocked-route_conflict-enforcement_suspected")]
    public void Slug_GitHubHeading_MatchesGitHubAlgorithm(string heading, string expected) =>
        Assert.Equal(expected, Slug(heading));

    [Fact]
    public void HeadingSlugs_DuplicateHeadings_GetNumericSuffix()
    {
        var slugs = HeadingSlugs("# T\n\n### Step 1\n\n### Step 1\n\n```\n## not a heading\n```\n");

        Assert.Contains("step-1", slugs);
        Assert.Contains("step-1-1", slugs);
        Assert.DoesNotContain("not-a-heading", slugs);
    }

    [Fact]
    public void MarkdownLinks_AnchorFragments_ResolveToExistingHeadings()
    {
        var broken = new List<string>();
        foreach (var file in MarkdownFiles())
        {
            var dir = Path.GetDirectoryName(file)!;
            foreach (var line in ProseLines(File.ReadAllText(file)))
            {
                foreach (Match m in LinkTarget().Matches(line))
                {
                    var target = m.Groups["target"].Value;
                    var hash = target.IndexOf('#', StringComparison.Ordinal);
                    if (hash < 0 || target.StartsWith("http", StringComparison.OrdinalIgnoreCase)
                        || target.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var fragment = Uri.UnescapeDataString(target[(hash + 1)..]);
                    var pathPart = Uri.UnescapeDataString(target[..hash]);
                    var targetFile = pathPart.Length == 0
                        ? file
                        : Path.GetFullPath(Path.Combine(dir, pathPart.Replace('/', Path.DirectorySeparatorChar)));
                    if (!targetFile.EndsWith(".md", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    if (!File.Exists(targetFile) || !HeadingSlugs(File.ReadAllText(targetFile)).Contains(fragment.ToLowerInvariant()))
                    {
                        broken.Add($"{Rel(file)}: ]({target})");
                    }
                }
            }
        }

        Assert.True(broken.Count == 0, "Anchors that do not resolve:" + Environment.NewLine + string.Join(Environment.NewLine, broken));
    }

    [Fact]
    public void MarkdownLinks_Targets_AreNeverAbsoluteBackslashedOrPlainHttp()
    {
        var bad = new List<string>();
        foreach (var file in MarkdownFiles())
        {
            foreach (var line in ProseLines(File.ReadAllText(file)))
            {
                foreach (Match m in LinkTarget().Matches(line))
                {
                    var t = m.Groups["target"].Value;
                    if (t.Contains('\\', StringComparison.Ordinal)
                        || Regex.IsMatch(t, @"^[A-Za-z]:[\\/]")
                        || t.StartsWith('/')
                        || t.StartsWith("file:", StringComparison.OrdinalIgnoreCase)
                        || t.StartsWith("http:", StringComparison.OrdinalIgnoreCase))
                    {
                        bad.Add($"{Rel(file)}: ]({t})");
                    }
                }
            }
        }

        Assert.True(bad.Count == 0, "Non-portable or insecure link targets:" + Environment.NewLine + string.Join(Environment.NewLine, bad));
    }

    [Fact]
    public void MarkdownFiles_CodeFences_AreBalanced()
    {
        var unbalanced = MarkdownFiles()
            .Where(f => File.ReadAllLines(f).Count(l => l.TrimStart().StartsWith("```", StringComparison.Ordinal)) % 2 != 0)
            .Select(Rel)
            .ToList();

        Assert.True(unbalanced.Count == 0, "Unbalanced ``` fences: " + string.Join(", ", unbalanced));
    }

    [Fact]
    public void Readme_Links_EveryDocAndAdrIsReachable()
    {
        var readme = File.ReadAllText(RepoPaths.Combine("README.md"));
        var missing = Directory.EnumerateFiles(RepoPaths.Combine("docs"), "*.md", SearchOption.AllDirectories)
            .Select(Rel)
            .Where(e => !readme.Contains("(" + e + ")", StringComparison.Ordinal))
            .ToList();

        Assert.True(missing.Count == 0, "README does not link: " + string.Join(", ", missing));
    }

    [Fact]
    public void Readme_AdrTable_ListsExactlyTheAdrsOnDisk()
    {
        var readme = File.ReadAllText(RepoPaths.Combine("README.md"));
        var linked = Regex.Matches(readme, @"\]\((docs/adr/ADR-[^)#]+\.md)\)")
            .Select(m => m.Groups[1].Value)
            .ToHashSet(StringComparer.Ordinal);
        var onDisk = Directory.EnumerateFiles(RepoPaths.Combine("docs", "adr"), "*.md")
            .Select(Rel)
            .ToHashSet(StringComparer.Ordinal);

        Assert.True(onDisk.SetEquals(linked), $"on disk only: {string.Join(", ", onDisk.Except(linked))}; linked only: {string.Join(", ", linked.Except(onDisk))}");
    }

    [Fact]
    public void Docs_BacktickedRepoPaths_PointToExistingFiles()
    {
        const string Roots = "src|tests|scripts|policies|docs|installer|\\.github|\\.config";
        var rx = new Regex("`(?<p>(?:(?:" + Roots + ")/[A-Za-z0-9_.\\-/]+|SPEC\\.md|README\\.md|global\\.json|Directory\\.[A-Za-z.]+|NetworkTrafficManager\\.sln))`");
        var missing = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var file in MarkdownFiles())
        {
            foreach (var line in File.ReadAllLines(file))
            {
                foreach (Match m in rx.Matches(line))
                {
                    var p = m.Groups["p"].Value.TrimEnd('.', '/');
                    if (p.Contains("/bin/", StringComparison.Ordinal) || p.Contains("/obj/", StringComparison.Ordinal)
                        || p.StartsWith("installer/bin", StringComparison.Ordinal))
                    {
                        continue;
                    }


                    var full = RepoPaths.Combine(p.Split('/'));
                    if (!File.Exists(full) && !Directory.Exists(full))
                    {
                        missing.Add($"{Rel(file)}: `{p}`");
                    }
                }
            }
        }

        Assert.True(missing.Count == 0, "Docs mention repo paths that do not exist:" + Environment.NewLine + string.Join(Environment.NewLine, missing));
    }

    [Fact]
    public void Docs_IPv4Literals_AreOnlyPrivateReservedOrDocumentationRanges()
    {
        var offenders = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var file in MarkdownFiles().Append(ScriptPath).Append(CiPath))
        {
            foreach (Match m in IPv4().Matches(File.ReadAllText(file)))
            {
                var o = m.Groups.Cast<Group>().Skip(1).Select(g => int.Parse(g.Value, CultureInfo.InvariantCulture)).ToArray();
                if (o.Any(x => x > 255))
                {
                    continue; // not an address (a version number such as 10.0.26200.1)
                }

                var ok = o[0] is 10 or 127 or 0 or 255
                    || (o[0] == 172 && o[1] is >= 16 and <= 31)
                    || (o[0] == 192 && o[1] == 168)
                    || (o[0] == 169 && o[1] == 254)
                    || (o[0] == 192 && o[1] == 0 && o[2] == 2)
                    || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                    || (o[0] == 203 && o[1] == 0 && o[2] == 113)
                    || (o[0] == 198 && o[1] is 18 or 19)
                    || (o[0] == 100 && o[1] is >= 64 and <= 127)
                    || o[0] >= 224;
                if (!ok)
                {
                    offenders.Add($"{Rel(file)}: {m.Value}");
                }
            }
        }

        Assert.True(offenders.Count == 0, "Public-looking IPv4 literals:" + Environment.NewLine + string.Join(Environment.NewLine, offenders));
    }

    [GeneratedRegex(@"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.]*\d)")]
    private static partial Regex IPv4();

    [Fact]
    public void Docs_NeverRecommendExecutionPolicyChanges()
    {
        var offenders = new List<string>();
        foreach (var file in MarkdownFiles().Append(ScriptPath).Append(CiPath))
        {
            foreach (var line in File.ReadAllLines(file))
            {
                if (Regex.IsMatch(line, @"Set-ExecutionPolicy|-ExecutionPolicy\s+(Bypass|Unrestricted)|-ep\s+bypass|powershell(\.exe)?\s+-ep\b", RegexOptions.IgnoreCase))
                {
                    offenders.Add($"{Rel(file)}: {line.Trim()}");
                }
            }
        }

        Assert.True(offenders.Count == 0, string.Join(Environment.NewLine, offenders));
    }

    // ---------------------------------------------------------------- ADRs

    [Fact]
    public void Adrs_NumbersAreContiguousFromOneToEight()
    {
        var numbers = Directory.EnumerateFiles(RepoPaths.Combine("docs", "adr"), "ADR-*.md")
            .Select(f => int.Parse(Path.GetFileName(f).AsSpan(4, 3), CultureInfo.InvariantCulture))
            .Order()
            .ToArray();

        Assert.Equal(Enumerable.Range(1, 8), numbers);
    }

    [Theory]
    [MemberData(nameof(AdrFiles))]
    public void Adr_TitleMatchesFileNumber(string file)
    {
        var first = File.ReadLines(RepoPaths.Combine("docs", "adr", file)).First(l => l.Length > 0);

        Assert.StartsWith("# " + file[..7] + ":", first, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(AdrFiles))]
    public void Adr_HasStatusContextDecisionConsequences(string file)
    {
        var slugs = HeadingSlugs(File.ReadAllText(RepoPaths.Combine("docs", "adr", file)));

        foreach (var required in new[] { "status", "context", "decision", "consequences" })
        {
            Assert.Contains(required, slugs);
        }
    }

    [Theory]
    [MemberData(nameof(AdrFiles))]
    public void Adr_StatusIsRecognisedAndNonEmpty(string file)
    {
        var lines = ProseLines(File.ReadAllText(RepoPaths.Combine("docs", "adr", file)));
        var idx = lines.FindIndex(l => l.Trim().Equals("## Status", StringComparison.Ordinal));
        var status = idx < 0 ? string.Empty : lines.Skip(idx + 1).FirstOrDefault(l => l.Trim().Length > 0) ?? string.Empty;

        Assert.True(idx >= 0, "no ## Status heading");
        Assert.Matches(@"^(Proposed|Accepted|To approve|Conditional on G0|Superseded|Deprecated|Rejected)\b", status);
    }

    [Theory]
    [InlineData("ADR-004-approved-routes-g0-gated.md")]
    [InlineData("ADR-005-explicit-browser-proxy.md")]
    public void Adr_GatedByG0_StatusSaysSo(string file)
    {
        var text = File.ReadAllText(RepoPaths.Combine("docs", "adr", file));
        var status = Regex.Match(text, @"## Status\s+(?<s>[^\n]+)").Groups["s"].Value;

        Assert.Contains("G0", status, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(AdrFiles))]
    public void Adr_HasNoUnfinishedMarkers(string file)
    {
        var text = File.ReadAllText(RepoPaths.Combine("docs", "adr", file));

        Assert.DoesNotMatch(@"\b(TODO|TBD|FIXME|XXX|lorem ipsum)\b", text);
    }

    // ---------------------------------------------------------------- runbook vs source

    [Fact]
    public void Runbook_EventCodes_AreCodesTheSourceActuallyEmits()
    {
        var runbook = File.ReadAllText(RepoPaths.Combine("docs", "OPERATIONS-RUNBOOK.md"));
        var start = runbook.IndexOf("## 2. Event IDs", StringComparison.Ordinal);
        var end = runbook.IndexOf("## 3.", start, StringComparison.Ordinal);
        Assert.InRange(start, 0, end);

        // The "Typical codes" column (4th cell) of the ID table plus the JSONL-only line.
        var cells = runbook[start..end].Split('\n')
            .Where(l => l.StartsWith("| 1", StringComparison.Ordinal) || l.StartsWith("JSONL-only", StringComparison.Ordinal))
            .Select(l => l.StartsWith('|') ? l.Split('|')[4] : l);
        var codes = cells.SelectMany(c => CodeToken().Matches(c)).Select(m => m.Groups[1].Value).Distinct(StringComparer.Ordinal).ToList();
        Assert.True(codes.Count >= 20, "event code table not found");

        var sources = Directory.EnumerateFiles(RepoPaths.Combine("src"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar, StringComparison.Ordinal)
                        && !f.Contains(Path.DirectorySeparatorChar + "bin" + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            .ToDictionary(f => f, File.ReadAllText);
        var all = string.Join('\n', sources.Values);
        var core = string.Join('\n', sources.Where(s => s.Key.Contains(Path.DirectorySeparatorChar + "Ntm.Core" + Path.DirectorySeparatorChar, StringComparison.Ordinal)).Select(s => s.Value));

        // A code is emitted as a string literal, or comes from a Core wire-name enum (DNS_FAILURE <- DnsFailure).
        var missing = codes.Where(c =>
            !all.Contains('"' + c + '"', StringComparison.Ordinal)
            && !Regex.IsMatch(core, @"\b" + string.Concat(c.Split('_').Select(p => p[..1] + p[1..].ToLowerInvariant())) + @"\b")).ToList();

        Assert.True(missing.Count == 0, "Runbook lists codes the source never emits: " + string.Join(", ", missing));
    }

    // ---------------------------------------------------------------- CI workflow

    [Fact]
    public void Ci_Yaml_HasNoTabsAndEndsWithNewline()
    {
        var text = Ci();

        Assert.DoesNotContain('\t', text);
        Assert.EndsWith("\n", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Ci_Triggers_PullRequestPushMainAndWeeklySchedule_NoPullRequestTarget()
    {
        var text = Ci();

        Assert.Matches(@"(?m)^on:", text);
        Assert.Matches(@"(?m)^\s+pull_request:", text);
        Assert.Matches(@"(?m)^\s+push:\s*\r?\n\s+branches:\s*\[main\]", text);
        Assert.DoesNotContain("pull_request_target", text, StringComparison.Ordinal);
        var cron = Regex.Match(text, @"cron:\s*""(?<c>[^""]+)""").Groups["c"].Value;
        Assert.Equal(5, cron.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length);
    }

    [Fact]
    public void Ci_Permissions_AreReadOnlyAndNoSecretsAreUsed()
    {
        var text = Ci();

        Assert.Matches(@"(?m)^permissions:\s*\r?\n\s+contents:\s*read\s*(#.*)?\r?$", text);
        Assert.DoesNotMatch(@":\s*write\b", text);
        Assert.DoesNotContain("secrets.", text, StringComparison.Ordinal);
        Assert.DoesNotContain("GITHUB_TOKEN", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Ci_Actions_ArePinnedByCommitShaWithTheTagKeptAsComment()
    {
        // A mutable tag (even a major one) can be moved by a compromised action repository: pin the commit.
        var uses = Ci().Split('\n').Select(l => l.TrimEnd('\r')).Where(l => l.Contains("uses:", StringComparison.Ordinal)).ToList();

        Assert.NotEmpty(uses);
        Assert.All(uses, l => Assert.Matches(@"uses:\s*[\w./-]+@[0-9a-f]{40}\s+#\s*v\d+(\.\d+)*\s*$", l));
    }

    [Fact]
    public void Ci_NothingIsAllowedToFailSilently()
    {
        var text = Ci();

        Assert.DoesNotContain("continue-on-error", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotMatch(@"(?m)^\s*if:\s*(false|\$\{\{\s*false\s*\}\})", text);
        Assert.DoesNotMatch(@"\|\|\s*(true|exit\s+0|\$true)", text);
        Assert.DoesNotMatch(@"(?i)SilentlyContinue|-ErrorAction\s+Ignore", text);
        Assert.DoesNotMatch(@"(?m)^\s*exit\s+0\s*$", text);
    }

    [Fact]
    public void Ci_Build_RestoresThenBuildsReleaseWithWarningsAsErrors()
    {
        var text = Ci();
        var restore = text.IndexOf("dotnet restore NetworkTrafficManager.sln", StringComparison.Ordinal);
        var build = StepContaining("dotnet build NetworkTrafficManager.sln");

        Assert.True(restore >= 0, "restore step missing");
        Assert.True(restore < text.IndexOf("dotnet build NetworkTrafficManager.sln", StringComparison.Ordinal));
        Assert.Contains("-c Release", build, StringComparison.Ordinal);
        Assert.Matches(@"-warnaserror|-p:TreatWarningsAsErrors=true", build);
        Assert.DoesNotMatch(@"(?i)-nowarn|-p:NoWarn|-warnnotaserror|TreatWarningsAsErrors=false", build);
    }

    [Fact]
    public void Ci_Props_TreatWarningsAsErrorsAndNuGetAuditStaysVisible()
    {
        var props = File.ReadAllText(RepoPaths.Combine("Directory.Build.props"));

        Assert.Contains("<TreatWarningsAsErrors>true</TreatWarningsAsErrors>", props, StringComparison.Ordinal);
        Assert.Contains("<NuGetAudit>true</NuGetAudit>", props, StringComparison.Ordinal);
    }

    [Fact]
    public void Ci_Test_UsesSolutionReleaseNoBuildAndNeverRequestsLabTests()
    {
        var text = Ci();
        var test = StepContaining("dotnet test");

        Assert.Contains("--solution NetworkTrafficManager.sln", test, StringComparison.Ordinal);
        Assert.Contains("-c Release", test, StringComparison.Ordinal);
        Assert.Contains("--no-build", test, StringComparison.Ordinal);
        Assert.DoesNotMatch(@"--explicit|--filter-query[^\n]*Lab", test);
        Assert.DoesNotMatch(@"--filter-trait\s+""?Category=Lab", text);
        Assert.True(text.IndexOf("dotnet build NetworkTrafficManager.sln", StringComparison.Ordinal) < text.IndexOf("dotnet test", StringComparison.Ordinal));
    }

    [Fact]
    public void Ci_Test_SetsNtmMsiToTheFileTheInstallerBuildProducesAndUploads()
    {
        var text = Ci();
        var wixproj = File.ReadAllText(RepoPaths.Combine("installer", "Ntm.Installer.wixproj"));

        var output = Regex.Match(wixproj, @"<OutputName>(?<n>[^<]+)</OutputName>").Groups["n"].Value;
        Assert.Contains($"installer\\bin\\Release\\{output}.msi", text, StringComparison.Ordinal);
        Assert.Contains("installer/bin/Release/*.msi", text, StringComparison.Ordinal);
        Assert.True(text.IndexOf("Ntm.Installer.wixproj", StringComparison.Ordinal) < text.IndexOf("NTM_MSI", StringComparison.Ordinal),
            "the MSI must be built before the tests that read it");
    }

    [Fact]
    public void Ci_Publish_CoversEveryShippedExecutableProject()
    {
        var publish = StepContaining("dotnet publish");

        foreach (var p in new[] { "Ntm.Service", "Ntm.Ui", "Ntm.Cli" })
        {
            Assert.Contains(p, publish, StringComparison.Ordinal);
            Assert.True(Directory.Exists(RepoPaths.Combine("src", p)), p);
        }

        Assert.Contains("-r win-x64 --self-contained", publish, StringComparison.Ordinal);
        Assert.Contains("exit $LASTEXITCODE", publish, StringComparison.Ordinal);
    }

    [Fact]
    public void Ci_VulnerabilityGate_ChecksTransitivePackagesAndThrowsOnFindings()
    {
        var gate = StepContaining("--vulnerable");

        Assert.Contains("dotnet list NetworkTrafficManager.sln package --vulnerable --include-transitive", gate, StringComparison.Ordinal);
        Assert.Contains("--format json", gate, StringComparison.Ordinal);
        Assert.Matches(@"if\s*\(\$LASTEXITCODE\s+-ne\s+0\)\s*\{\s*throw", gate);
        Assert.Matches(@"if\s*\(\$json\s+-match\s+'[^']+'\)\s*\{[^}]*throw", gate);
        Assert.Contains("shell: pwsh", gate, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("{\n  \"version\": 1,\n  \"projects\": [{ \"frameworks\": [{ \"topLevelPackages\": [{ \"id\": \"Evil.Pkg\", \"vulnerabilities\": [{ \"severity\": \"High\" }] }] }] }]\n}", true)]
    [InlineData("{\"projects\":[{\"frameworks\":[{\"transitivePackages\":[{\"id\":\"X\",\"vulnerabilities\":[{\"severity\":\"Low\"}]}]}]}]}", true)]
    [InlineData("{\"version\":1,\"projects\":[{\"path\":\"a.csproj\",\"frameworks\":[{\"framework\":\"net10.0\",\"topLevelPackages\":[{\"id\":\"Fine\"}]}]}]}", false)]
    [InlineData("", false)]
    public void Ci_VulnerabilityGate_PatternMatchesRealDotnetListJsonShape(string json, bool shouldFail)
    {
        var pattern = Regex.Match(StepContaining("--vulnerable"), @"\$json\s+-match\s+'(?<p>[^']+)'").Groups["p"].Value;

        Assert.NotEmpty(pattern);
        Assert.Equal(shouldFail, Regex.IsMatch(json, pattern));
    }

    [Fact]
    public void Ci_VulnerabilityGate_RunsAfterBuildAndBeforeArtifactUpload()
    {
        var text = Ci();
        var gate = text.IndexOf("--vulnerable", StringComparison.Ordinal);

        Assert.True(gate > text.IndexOf("dotnet build NetworkTrafficManager.sln", StringComparison.Ordinal));
        Assert.True(gate < text.IndexOf("actions/upload-artifact", StringComparison.Ordinal));
    }

    [Fact]
    public void Ci_Sbom_UsesPinnedLocalToolAndIsUploadedEvenWhenAnEarlierStepFails()
    {
        var sbom = StepContaining("CycloneDX");
        var upload = StepContaining("actions/upload-artifact");
        using var manifest = JsonDocument.Parse(File.ReadAllText(RepoPaths.Combine(".config", "dotnet-tools.json")));
        var root = manifest.RootElement;
        var tool = root.GetProperty("tools").GetProperty("cyclonedx");

        Assert.Contains("dotnet tool restore", sbom, StringComparison.Ordinal);
        Assert.Contains("dotnet-CycloneDX NetworkTrafficManager.sln", sbom, StringComparison.Ordinal);
        Assert.Contains("-F Json", sbom, StringComparison.Ordinal);
        Assert.Contains("-o artifacts/sbom", sbom, StringComparison.Ordinal);
        Assert.Matches(@"^\d+\.\d+\.\d+$", tool.GetProperty("version").GetString()!);
        Assert.Contains("dotnet-CycloneDX", tool.GetProperty("commands").EnumerateArray().Select(c => c.GetString()));
        Assert.True(root.GetProperty("isRoot").GetBoolean());
        Assert.Contains("if: always()", upload, StringComparison.Ordinal);
        Assert.Contains("artifacts/sbom", upload, StringComparison.Ordinal);
        Assert.Contains("TestResults", upload, StringComparison.Ordinal);
    }

    [Fact]
    public void Ci_Setup_CheckoutAndSdkPinnedBeforeAnyDotnetCommand()
    {
        var text = Ci();
        var firstDotnet = text.IndexOf("dotnet restore", StringComparison.Ordinal);
        var checkout = text.IndexOf("actions/checkout@", StringComparison.Ordinal);
        var setup = text.IndexOf("actions/setup-dotnet@", StringComparison.Ordinal);

        Assert.InRange(checkout, 0, firstDotnet);
        Assert.InRange(setup, 0, firstDotnet);
        Assert.Contains("global-json-file: global.json", text, StringComparison.Ordinal);
        Assert.Contains("runs-on: windows-latest", text, StringComparison.Ordinal);
        Assert.Matches(@"timeout-minutes:\s*\d+", text);
        Assert.Matches(@"cancel-in-progress:\s*true", text);
    }

    [Fact]
    public void Ci_Repo_EveryLabTraitedTestIsExplicit()
    {
        var offenders = new List<string>();
        var sep = Path.DirectorySeparatorChar;
        foreach (var file in Directory.EnumerateFiles(RepoPaths.Combine("tests"), "*.cs", SearchOption.AllDirectories)
                     .Where(f => !f.Contains($"{sep}obj{sep}", StringComparison.Ordinal)
                                 && !f.Contains($"{sep}bin{sep}", StringComparison.Ordinal)
                                 && !f.EndsWith("DocsCiScriptTests.cs", StringComparison.Ordinal)))
        {
            var lines = File.ReadAllLines(file);
            for (var i = 0; i < lines.Length; i++)
            {
                if (!LabTrait().IsMatch(lines[i]))
                {
                    continue;
                }

                var lo = i;
                while (lo > 0 && lines[lo - 1].TrimStart().StartsWith('['))
                {
                    lo--;
                }

                var hi = i;
                while (hi + 1 < lines.Length && lines[hi + 1].TrimStart().StartsWith('['))
                {
                    hi++;
                }

                var group = string.Join('\n', lines[lo..(hi + 1)]);
                var following = hi + 1 < lines.Length ? lines[hi + 1] : string.Empty;
                bool ok;
                if (Regex.IsMatch(following, @"\bclass\b"))
                {
                    // class-level trait: every test of that class (until the closing brace at column 0) must be Explicit
                    var end = Array.FindIndex(lines, hi + 1, l => l == "}");
                    var body = lines[(hi + 1)..(end < 0 ? lines.Length : end)];
                    ok = body.Where(l => Regex.IsMatch(l, @"\[(Fact|Theory)\b")).All(l => l.Contains("Explicit = true", StringComparison.Ordinal));
                }
                else
                {
                    ok = group.Contains("Explicit = true", StringComparison.Ordinal);
                }

                if (!ok)
                {
                    offenders.Add($"{Rel(file)}:{i + 1}");
                }
            }
        }

        Assert.True(offenders.Count == 0, "Lab tests that would run by default: " + string.Join(", ", offenders));
    }

    [GeneratedRegex(@"Trait\(\s*""Category""\s*,\s*""Lab""\s*\)")]
    private static partial Regex LabTrait();

    // ---------------------------------------------------------------- collection script: static text

    [Fact]
    public void Script_Code_HasNoMutatingOrExecutionPolicyOrDownloadConstructs()
    {
        // Set-StrictMode and New-Item for the (single) output folder are the only allowed exceptions.
        var scrubbed = ScriptCode()
            .Replace("Set-StrictMode", string.Empty, StringComparison.Ordinal)
            .Replace("New-Item -ItemType Directory -Path $OutputPath -ErrorAction Stop", string.Empty, StringComparison.Ordinal);
        var forbidden = new[]
        {
            @"\b(Set|New|Remove|Disable|Enable|Add|Clear|Start|Stop|Restart|Invoke|Register|Unregister|Install|Uninstall|Update|Reset|Rename|Move|Copy|Import|Export|Send|Save|Write)-(?!Verbose\b|Warning\b)\w+",
            @"-ExecutionPolicy|Bypass|Unrestricted",
            @"\bnetsh\b",
            @"(?i)route(\.exe)?""?\s+(add|delete|change|-f|-p)\b",
            @"\b(iex|Invoke-Expression|DownloadString|DownloadFile|Invoke-WebRequest|Invoke-RestMethod|curl|wget)\b",
            @"\b(reg|regedit|sc|schtasks|wevtutil|ipconfig|nslookup|ping|tracert|pathping)(\.exe)?\s",
            @"\b(Set-Content|Add-Content|Tee-Object|Export-Csv|Export-Clixml)\b",
        };

        foreach (var pattern in forbidden)
        {
            Assert.DoesNotMatch(pattern, scrubbed);
        }
    }

    [Fact]
    public void Script_RouteExe_IsOnlyEverCalledWithPrint()
    {
        var code = ScriptCode();
        var calls = Regex.Matches(code, @"ROUTE\.EXE""\s*(?<a>[^\s}]*)", RegexOptions.IgnoreCase);

        Assert.NotEmpty(calls);
        Assert.All(calls, m => Assert.Equal("print", m.Groups["a"].Value));
        Assert.Contains("$env:SystemRoot\\System32\\ROUTE.EXE", code, StringComparison.Ordinal);
    }

    [Fact]
    public void Script_NetworkTrafficOnlyTowardsApprovedParameters()
    {
        var code = ScriptCode();

        var calls = Regex.Matches(code, @"Script = \{ (Test-NetConnection|Find-NetRoute)([^}]*)\}").ToList();
        Assert.Equal(2, calls.Count);
        var tnc = calls.Single(c => c.Groups[1].Value == "Test-NetConnection").Groups[2].Value;
        var fnr = calls.Single(c => c.Groups[1].Value == "Find-NetRoute").Groups[2].Value;
        Assert.Matches(@"^\s*-ComputerName \$ApprovedHost -Port 443\s*$", tnc);
        Assert.Matches(@"^\s*-RemoteIPAddress \$ApprovedIp\s*$", fnr);
        Assert.Matches(@"if \(\$PSBoundParameters\.ContainsKey\('ApprovedHost'\)\)\s*\{[^}]*Test-NetConnection", code);
        Assert.Matches(@"if \(\$PSBoundParameters\.ContainsKey\('ApprovedIp'\)\)\s*\{[^}]*Find-NetRoute", code);
        Assert.DoesNotMatch(@"(?i)-(TraceRoute|DiagnoseRouting)", code);
    }

    [Fact]
    public void Script_NoHardcodedHostsAddressesOrAbsolutePaths()
    {
        var code = ScriptCode();

        Assert.DoesNotMatch(@"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", code);
        Assert.DoesNotMatch(@"https?://", code);
        Assert.DoesNotMatch(@"[A-Za-z]:\\", code);
        Assert.DoesNotMatch(@"\$env:(TEMP|TMP|USERPROFILE|APPDATA|LOCALAPPDATA|PUBLIC|ProgramData|windir)\b", code);
    }

    [Fact]
    public void Script_EveryFileWrite_GoesThroughLiteralPathUnderOutputPath()
    {
        var code = ScriptCode();
        var writes = Regex.Matches(code, @"Out-File[^\r\n]*").Select(m => m.Value).ToList();

        Assert.NotEmpty(writes);
        Assert.All(writes, w => Assert.Matches(@"Out-File -LiteralPath (\$txtPath|\(Join-Path \$OutputPath )", w));
        Assert.All(writes, w => Assert.Contains("-Encoding utf8", w, StringComparison.Ordinal));
        Assert.Matches(@"\$txtPath = Join-Path \$OutputPath \(\$step\.Name \+ '\.txt'\)", code);
        Assert.DoesNotMatch(@"\$step\.Name[^\r\n]*\.\.", code);
    }

    [Fact]
    public void Script_StepNames_AreFixedLiteralsSoNoPathCanBeInjected()
    {
        var names = Regex.Matches(ScriptCode(), @"Name = '(?<n>[^']+)'").Select(m => m.Groups["n"].Value).ToList();

        Assert.NotEmpty(names);
        Assert.All(names, n => Assert.Matches(@"^[A-Za-z0-9\-]+$", n));
        Assert.Equal(names.Count, names.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.DoesNotContain("manifest", names);
    }

    [Fact]
    public void Script_Parameters_AreValidatedAndOutputPathIsMandatory()
    {
        var code = ScriptCode();

        Assert.Contains("[CmdletBinding()]", code, StringComparison.Ordinal);
        Assert.Matches(@"\[Parameter\(Mandatory\)\]\s*\[string\]\$OutputPath", code);
        Assert.Matches(@"\[ValidateScript\(\{ \$null -ne \(\$_ -as \[System\.Net\.IPAddress\]\) \}\)\]\s*\[string\]\$ApprovedIp", code);
        Assert.Contains("Set-StrictMode -Version Latest", code, StringComparison.Ordinal);
        Assert.Matches(@"\$ErrorActionPreference = 'Stop'", code);
        Assert.Contains("#Requires -Version 5.1", File.ReadAllText(ScriptPath), StringComparison.Ordinal);
    }

    [Fact]
    public void Script_Manifest_RecordsNoUserOrComputerNameSources()
    {
        var code = ScriptCode();

        Assert.DoesNotMatch(@"(?i)\$env:(USERNAME|USERDOMAIN|COMPUTERNAME|USERDNSDOMAIN)|\[(System\.)?Environment\]::(UserName|MachineName|UserDomainName)|\bhostname\b|Get-ComputerInfo|\$env:LOGONSERVER|WindowsIdentity\]::GetCurrent\(\)\.Name", code);
    }

    // ---------------------------------------------------------------- collection script: AST and behaviour (read-only)

    private static readonly string[] AllowedCommands =
    [
        "Set-StrictMode", "Test-Path", "Get-ChildItem", "New-Item", "Join-Path", "Out-File", "Out-String", "Format-List",
        "ConvertTo-Json", "Write-Verbose", "Write-Warning", "Get-NetAdapter", "Get-NetIPConfiguration", "Get-NetIPInterface",
        "Get-NetRoute", "Get-DnsClientServerAddress", "Get-DnsClientNrptPolicy", "Find-NetRoute", "Test-NetConnection",
    ];

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Script_Ast_ParsesCleanlyAndInvokesOnlyAllowlistedReadOnlyCommands()
    {
        var command = "$e=$null;$t=$null;"
            + "$ast=[System.Management.Automation.Language.Parser]::ParseFile(" + Q(ScriptPath) + ",[ref]$t,[ref]$e);"
            + "'ERRORS='+@($e).Count;"
            + "foreach($c in $ast.FindAll({$args[0] -is [System.Management.Automation.Language.CommandAst]},$true)){"
            + "$n=$c.GetCommandName(); if($null -eq $n){'DYN='+($c.Extent.Text -replace '\\s+',' ')}else{'CMD='+$n}};"
            + "'REDIR='+@($ast.FindAll({$args[0] -is [System.Management.Automation.Language.RedirectionAst]},$true)).Count";

        var (exit, stdout, stderr) = await RunPowerShellAsync(command, TestContext.Current.CancellationToken);

        Assert.True(exit == 0, stderr);
        var lines = stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.Trim()).ToList();
        Assert.Contains("ERRORS=0", lines);
        Assert.Contains("REDIR=0", lines);
        var commands = lines.Where(l => l.StartsWith("CMD=", StringComparison.Ordinal)).Select(l => l[4..]).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var unexpected = commands.Except(AllowedCommands, StringComparer.OrdinalIgnoreCase).ToList();
        Assert.True(unexpected.Count == 0, "Unexpected commands: " + string.Join(", ", unexpected));
        var dynamic = lines.Where(l => l.StartsWith("DYN=", StringComparison.Ordinal)).Select(l => l[4..]).ToList();
        Assert.All(dynamic, d => Assert.True(
            d == "& $step.Script" || d == "& \"$env:SystemRoot\\System32\\ROUTE.EXE\" print",
            "Unexpected dynamic invocation: " + d));
        Assert.Contains("Get-NetAdapter", commands);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Script_NonEmptyOutputFolder_IsRefusedAndLeftUntouched()
    {
        var dir = NewTempDir();
        try
        {
            var marker = Path.Combine(dir, "keep.txt");
            await File.WriteAllTextAsync(marker, "original", TestContext.Current.CancellationToken);

            var (exit, _, stderr) = await RunPowerShellAsync(RunScriptCommand("-OutputPath " + Q(dir)), TestContext.Current.CancellationToken);

            Assert.NotEqual(0, exit);
            Assert.Contains("not empty", stderr, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(["keep.txt"], Directory.GetFileSystemEntries(dir).Select(Path.GetFileName).ToArray());
            Assert.Equal("original", await File.ReadAllTextAsync(marker, TestContext.Current.CancellationToken));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Theory]
    [Trait("Category", "Integration")]
    [InlineData("not-an-ip")]
    [InlineData("999.1.1.1")]
    [InlineData("1.2.3.4; Remove-Item C:\\Windows")]
    public async Task Script_InvalidApprovedIp_IsRejectedBeforeAnythingIsCreated(string ip)
    {
        var parent = NewTempDir();
        try
        {
            var target = Path.Combine(parent, "out");

            var (exit, _, _) = await RunPowerShellAsync(
                RunScriptCommand("-OutputPath " + Q(target) + " -ApprovedIp " + Q(ip)), TestContext.Current.CancellationToken);

            Assert.NotEqual(0, exit);
            Assert.False(Directory.Exists(target), "output folder must not be created for a rejected parameter");
        }
        finally
        {
            Directory.Delete(parent, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Script_DefaultRun_WritesOnlyUnderOutputFolderWithManifestAndNoTrafficSteps()
    {
        var parent = NewTempDir();
        try
        {
            var target = Path.Combine(parent, "diag");

            var (exit, _, stderr) = await RunPowerShellAsync(RunScriptCommand("-OutputPath " + Q(target)), TestContext.Current.CancellationToken);

            Assert.True(exit == 0, stderr);
            var all = Directory.EnumerateFileSystemEntries(parent, "*", SearchOption.AllDirectories).ToList();
            Assert.All(all, p => Assert.StartsWith(target, p, StringComparison.OrdinalIgnoreCase));
            Assert.All(Directory.EnumerateFiles(target), f => Assert.Matches(@"\.(txt|json)$", f));

            using var manifest = JsonDocument.Parse(await File.ReadAllTextAsync(Path.Combine(target, "manifest.json"), TestContext.Current.CancellationToken));
            var root = manifest.RootElement;
            Assert.Equal("User", root.GetProperty("context").GetString());
            Assert.True(DateTimeOffset.TryParse(root.GetProperty("timestampUtc").GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out _));
            var names = root.GetProperty("commands").EnumerateArray().Select(c => c.GetProperty("name").GetString()).ToList();
            Assert.DoesNotContain("Find-NetRoute", names);
            Assert.DoesNotContain("Test-NetConnection", names);
            Assert.Contains("route-print", names);
            foreach (var c in root.GetProperty("commands").EnumerateArray())
            {
                var name = c.GetProperty("name").GetString()!;
                Assert.Equal(c.GetProperty("success").GetBoolean(), File.Exists(Path.Combine(target, name + ".txt")));
                Assert.DoesNotMatch(@"^(Set|New|Remove|Disable|Add)-", c.GetProperty("command").GetString()!);
            }

            var manifestText = await File.ReadAllTextAsync(Path.Combine(target, "manifest.json"), TestContext.Current.CancellationToken);
            Assert.DoesNotContain(Environment.UserName, manifestText, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Environment.MachineName, manifestText, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Directory.Delete(parent, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Script_DefaultRun_CollectedFilesDoNotContainTheComputerName()
    {
        // OPERATIONS-RUNBOOK section 4: "It records no user name or computer name".
        var parent = NewTempDir();
        try
        {
            var target = Path.Combine(parent, "diag");
            var (exit, _, stderr) = await RunPowerShellAsync(RunScriptCommand("-OutputPath " + Q(target)), TestContext.Current.CancellationToken);
            Assert.True(exit == 0, stderr);

            var leaking = new List<string>();
            foreach (var f in Directory.EnumerateFiles(target))
            {
                var text = await File.ReadAllTextAsync(f, TestContext.Current.CancellationToken);
                var hit = text.Split('\n').FirstOrDefault(l => l.Contains(Environment.MachineName, StringComparison.OrdinalIgnoreCase));
                if (hit is not null)
                {
                    leaking.Add(Path.GetFileName(f) + " -> " + hit.Trim().Replace(Environment.MachineName, "<MACHINE>", StringComparison.OrdinalIgnoreCase));
                }
            }

            Assert.True(leaking.Count == 0, "Computer name found in: " + string.Join(" | ", leaking));
        }
        finally
        {
            Directory.Delete(parent, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Script_ExistingEmptyOutputFolder_IsAccepted()
    {
        var dir = NewTempDir();
        try
        {
            var (exit, _, stderr) = await RunPowerShellAsync(RunScriptCommand("-OutputPath " + Q(dir)), TestContext.Current.CancellationToken);

            Assert.True(exit == 0, stderr);
            Assert.True(File.Exists(Path.Combine(dir, "manifest.json")));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
