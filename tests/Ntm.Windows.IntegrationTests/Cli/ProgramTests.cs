using System.Text.Json;
using Ntm.Cli;
using Ntm.Core.Serialization;
using Ntm.Windows.IntegrationTests.TestSupport;

namespace Ntm.Windows.IntegrationTests.Cli;

// M3 acceptance: the ntm entry point run in-process against the real Windows adapters (read-only).
public sealed class ProgramTests
{
    [Fact]
    public async Task RunAsync_UnknownVerb_ReturnsUsageErrorEnvelope()
    {
        var run = await RunAsync("frobnicate");

        Assert.Equal(ExitCodes.Usage, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        using var json = JsonDocument.Parse(run.Stderr);
        Assert.False(json.RootElement.GetProperty("ok").GetBoolean());
        Assert.Equal("USAGE_ERROR", json.RootElement.GetProperty("code").GetString());
    }

    [Fact]
    public async Task RunAsync_NoArguments_ReturnsUsageError()
    {
        var run = await RunAsync();

        Assert.Equal(ExitCodes.Usage, run.ExitCode);
    }

    [Fact]
    public async Task RunAsync_Version_PrintsVersionAndReturnsOk()
    {
        var run = await RunAsync("--version");

        Assert.Equal(ExitCodes.Ok, run.ExitCode);
        Assert.Equal(string.Empty, run.Stderr);
        Assert.True(Version.TryParse(run.Stdout.Trim().Split('-')[0], out _), run.Stdout);
    }

    [Fact]
    public async Task RunAsync_Help_ListsEveryVerbAndReturnsOk()
    {
        var run = await RunAsync("help");

        Assert.Equal(ExitCodes.Ok, run.ExitCode);
        foreach (var verb in new[] { "snapshot", "diff", "route", "validate-policy", "probe", "edge" })
        {
            Assert.Contains(verb, run.Stdout, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("approved-routes-inert.json")]
    [InlineData("diagnostics-only.json")]
    public async Task RunAsync_ValidatePolicyExample_IsValidAndDiagnosticsOnly(string file)
    {
        var run = await RunAsync("validate-policy", RepoRoot.Combine("policies", "examples", file));

        Assert.Equal(ExitCodes.Ok, run.ExitCode);
        using var json = JsonDocument.Parse(run.Stdout);
        Assert.True(json.RootElement.GetProperty("valid").GetBoolean());
        Assert.Equal("DiagnosticsOnly", json.RootElement.GetProperty("mode").GetString());
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task RunAsync_SnapshotOut_WritesSnapshotWithInterfaceAndIpv4Route()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("a.json");

        var run = await RunAsync("snapshot", "--out", path);

        Assert.Equal(ExitCodes.Ok, run.ExitCode);
        var snapshot = CoreJson.DeserializeSnapshot(await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken));
        Assert.NotEmpty(snapshot.Interfaces);
        Assert.Contains(snapshot.Routes, r => r.Destination.IsIpv4);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task RunAsync_DiffOfSnapshotWithItself_ReturnsOkWithNoChanges()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("a.json");
        var snapshot = await RunAsync("snapshot", "--out", path);
        Assert.Equal(ExitCodes.Ok, snapshot.ExitCode);

        var run = await RunAsync("diff", path, path);

        Assert.Equal(ExitCodes.Ok, run.ExitCode);
        using var json = JsonDocument.Parse(run.Stdout);
        Assert.Empty(json.RootElement.GetProperty("changes").EnumerateArray());
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task RunAsync_Route1111_ReportsInterfaceAndNextHop()
    {
        var run = await RunAsync("route", "1.1.1.1");

        if (run.ExitCode == ExitCodes.Negative)
        {
            Assert.Skip("This machine has no route to 1.1.1.1 (no default route).");
        }

        Assert.Equal(ExitCodes.Ok, run.ExitCode);
        using var json = JsonDocument.Parse(run.Stdout);
        var root = json.RootElement;
        Assert.True(root.GetProperty("found").GetBoolean());
        Assert.False(string.IsNullOrEmpty(root.GetProperty("interfaceName").GetString()));
        Assert.False(string.IsNullOrEmpty(root.GetProperty("nextHop").GetString()));
    }

    private static async Task<(int ExitCode, string Stdout, string Stderr)> RunAsync(params string[] args)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var exit = await CliProgram.RunAsync(args, stdout, stderr);
        return (exit, stdout.ToString(), stderr.ToString());
    }
}
