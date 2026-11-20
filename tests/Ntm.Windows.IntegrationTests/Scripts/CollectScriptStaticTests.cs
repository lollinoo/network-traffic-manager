using System.Text.RegularExpressions;
using Ntm.Windows.IntegrationTests.TestSupport;

namespace Ntm.Windows.IntegrationTests.Scripts;

// Static checks only: the script is never executed here.
public sealed partial class CollectScriptStaticTests
{
    private static readonly string[] ExactAllowed =
    [
        "Find-NetRoute", "Test-NetConnection", "New-Item", "Out-File", "Out-String", "ConvertTo-Json",
        "Set-StrictMode", "Join-Path", "Test-Path", "Format-List", "Select-Object", "Where-Object",
        "ForEach-Object", "Write-Verbose", "Write-Warning",
    ];

    public static TheoryData<string> ForbiddenPatterns => new()
    {
        @"\bSet-(?!StrictMode\b)",
        @"New-NetRoute",
        @"\bRemove-",
        @"netsh",
        @"Invoke-Expression",
        @"\biex\b",
        @"Start-Process",
        @"-ExecutionPolicy",
        @"\broute(\.exe)?""?\s+(add|delete|change|-f)\b",
    };

    // The (?!\.ps1) lookahead skips the script's own file name in the help examples.
    [GeneratedRegex(@"\b[A-Z][a-z]+-[A-Z][A-Za-z0-9]*\b(?!\.ps1)")]
    private static partial Regex VerbNounRegex();

    private static string ReadScript() =>
        File.ReadAllText(RepoRoot.Combine("scripts", "Collect-NtmDiagnostics.ps1"));

    [Fact]
    public void Script_VerbNounTokens_AreAllInAllowlist()
    {
        var tokens = VerbNounRegex().Matches(ReadScript()).Select(m => m.Value).Distinct().ToList();

        Assert.Contains("Get-NetAdapter", tokens);
        var disallowed = tokens
            .Where(t => !t.StartsWith("Get-", StringComparison.Ordinal) && !ExactAllowed.Contains(t))
            .ToList();
        Assert.True(disallowed.Count == 0, "Not in allowlist: " + string.Join(", ", disallowed));
    }

    [Theory]
    [MemberData(nameof(ForbiddenPatterns))]
    public void Script_ForbiddenToken_MatchesNothing(string pattern)
    {
        var matches = Regex.Matches(ReadScript(), pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        Assert.Empty(matches);
    }

    [Fact]
    public void Script_Header_ContainsRequiresAndCmdletBinding()
    {
        var script = ReadScript();

        Assert.StartsWith("#Requires -Version 5.1", script, StringComparison.Ordinal);
        Assert.Contains("[CmdletBinding()]", script, StringComparison.Ordinal);
        Assert.Contains("Set-StrictMode -Version Latest", script, StringComparison.Ordinal);
        Assert.Contains("run as signed per org policy", script, StringComparison.Ordinal);
    }

    [Fact]
    public void Script_RouteExe_IsOnlyInvokedWithPrint()
    {
        var script = ReadScript();

        Assert.Contains(@"ROUTE.EXE"" print", script, StringComparison.Ordinal);
        Assert.Equal(1, Regex.Count(script, @"ROUTE\.EXE", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant));
    }

    [Fact]
    public void Script_ManifestAndOptionalSteps_AreIdentityFreeAndGated()
    {
        var script = ReadScript();

        foreach (var identitySource in new[] { "$env:USERNAME", "$env:COMPUTERNAME", "$env:USERDOMAIN", "MachineName", "[Environment]::UserName", "GetCurrent().Name" })
        {
            Assert.DoesNotContain(identitySource, script, StringComparison.OrdinalIgnoreCase);
        }

        Assert.Contains("ContainsKey('ApprovedIp')", script, StringComparison.Ordinal);
        Assert.Contains("ContainsKey('ApprovedHost')", script, StringComparison.Ordinal);
    }
}
