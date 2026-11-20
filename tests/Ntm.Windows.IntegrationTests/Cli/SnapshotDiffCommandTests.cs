using System.Net;
using System.Text.Json;
using Ntm.Cli.Commands;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Ports;
using Ntm.Core.Serialization;
using Ntm.Windows.IntegrationTests.TestSupport;

namespace Ntm.Windows.IntegrationTests.Cli;

public sealed class SnapshotDiffCommandTests
{
    private static readonly DateTimeOffset Captured = new(2000, 1, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly Guid InterfaceId = new("11111111-1111-1111-1111-111111111111");

    [Fact]
    public async Task Snapshot_OutPath_WritesCompleteSnapshotAndExitsZero()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("a.json");
        var inventory = new FakeInventory(Snapshot());

        var run = await RunSnapshotAsync(inventory, path);

        Assert.Equal(0, run.ExitCode);
        var snapshot = CoreJson.DeserializeSnapshot(await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken));
        Assert.NotEmpty(snapshot.Interfaces);
        Assert.Contains(snapshot.Routes, r => r.Destination.IsIpv4);
        var written = Parse(run.Stdout);
        Assert.True(written.GetProperty("ok").GetBoolean());
        Assert.Equal(path, written.GetProperty("path").GetString());
        Assert.Equal(1, written.GetProperty("interfaces").GetInt32());
        Assert.Equal(2, written.GetProperty("routes").GetInt32());
        Assert.Equal(string.Empty, run.Stderr);
        Assert.Equal([Path.GetFileName(path)], Directory.EnumerateFileSystemEntries(dir.FullPath).Select(Path.GetFileName));
    }

    [Fact]
    public async Task Snapshot_ExistingOutFile_IsOverwritten()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("a.json");
        await File.WriteAllTextAsync(path, "old", TestContext.Current.CancellationToken);

        var run = await RunSnapshotAsync(new FakeInventory(Snapshot()), path);

        Assert.Equal(0, run.ExitCode);
        Assert.Equal(2, CoreJson.DeserializeSnapshot(await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken)).Routes.Count);
    }

    [Fact]
    public async Task Snapshot_NoOut_PrintsSnapshotJsonToStdout()
    {
        var inventory = new FakeInventory(Snapshot());

        var run = await RunSnapshotAsync(inventory, null);

        Assert.Equal(0, run.ExitCode);
        var snapshot = CoreJson.DeserializeSnapshot(System.Text.Encoding.UTF8.GetBytes(run.Stdout));
        Assert.Equal(Snapshot().Routes.Count, snapshot.Routes.Count);
        Assert.Equal(string.Empty, run.Stderr);
    }

    [Fact]
    public async Task Snapshot_Always_CapturesUserContextWithPulseSecureService()
    {
        var inventory = new FakeInventory(Snapshot());

        await RunSnapshotAsync(inventory, null);

        var options = Assert.Single(inventory.Requests);
        Assert.Equal(ExecutionContextKind.User, options.Context);
        Assert.Equal(["PulseSecureService"], options.VendorServiceNames);
        Assert.True(options.IncludeVendorEvents);
    }

    [Fact]
    public async Task Snapshot_IncompleteWithOut_StillWritesFileAndExitsOne()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("a.json");
        var incomplete = Snapshot() with { Complete = false, CaptureErrors = ["ROUTES_UNAVAILABLE"] };

        var run = await RunSnapshotAsync(new FakeInventory(incomplete), path);

        Assert.Equal(1, run.ExitCode);
        Assert.True(File.Exists(path));
        Assert.False(CoreJson.DeserializeSnapshot(await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken)).Complete);
        Assert.Equal("SNAPSHOT_INCOMPLETE", Parse(run.Stderr).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Snapshot_OutDirectoryMissing_ExitsThree()
    {
        using var dir = new TempDirectory();

        var run = await RunSnapshotAsync(new FakeInventory(Snapshot()), dir.Combine("missing", "a.json"));

        Assert.Equal(3, run.ExitCode);
        Assert.Equal("SNAPSHOT_WRITE_FAILED", Parse(run.Stderr).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Snapshot_CaptureThrows_ExitsFour()
    {
        var run = await RunSnapshotAsync(new FakeInventory(Snapshot()) { Failure = new InvalidOperationException("boom") }, null);

        Assert.Equal(4, run.ExitCode);
        Assert.Equal("SNAPSHOT_CAPTURE_FAILED", Parse(run.Stderr).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Diff_SameFileTwice_ExitsZeroWithEmptyDiff()
    {
        using var dir = new TempDirectory();
        var a = await WriteSnapshotAsync(dir, "a.json", Snapshot());

        var run = await RunDiffAsync(a, a);

        Assert.Equal(0, run.ExitCode);
        Assert.Empty(Parse(run.Stdout).GetProperty("changes").EnumerateArray());
    }

    [Fact]
    public async Task Diff_RouteRemoved_ExitsOneAndReportsChange()
    {
        using var dir = new TempDirectory();
        var before = Snapshot();
        var a = await WriteSnapshotAsync(dir, "a.json", before);
        var b = await WriteSnapshotAsync(dir, "b.json", before with { Routes = [.. before.Routes.Take(1)] });

        var run = await RunDiffAsync(a, b);

        Assert.Equal(1, run.ExitCode);
        var change = Assert.Single(Parse(run.Stdout).GetProperty("changes").EnumerateArray());
        Assert.Equal("Route", change.GetProperty("area").GetString());
        Assert.Equal("Removed", change.GetProperty("kind").GetString());
    }

    [Fact]
    public async Task Diff_MissingFile_ExitsThree()
    {
        using var dir = new TempDirectory();
        var a = await WriteSnapshotAsync(dir, "a.json", Snapshot());

        var run = await RunDiffAsync(a, dir.Combine("nope.json"));

        Assert.Equal(3, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        Assert.Equal("SNAPSHOT_UNREADABLE", Parse(run.Stderr).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Diff_GarbageFile_ExitsThreeUnparseable()
    {
        using var dir = new TempDirectory();
        var a = await WriteSnapshotAsync(dir, "a.json", Snapshot());
        var garbage = dir.Combine("garbage.json");
        await File.WriteAllTextAsync(garbage, "this is not json", TestContext.Current.CancellationToken);

        var run = await RunDiffAsync(a, garbage);

        Assert.Equal(3, run.ExitCode);
        var error = Parse(run.Stderr);
        Assert.False(error.GetProperty("ok").GetBoolean());
        Assert.Equal("SNAPSHOT_UNPARSEABLE", error.GetProperty("code").GetString());
    }

    [Fact]
    public async Task Diff_JsonNull_ExitsThreeUnparseable()
    {
        using var dir = new TempDirectory();
        var a = await WriteSnapshotAsync(dir, "a.json", Snapshot());
        var nullFile = dir.Combine("null.json");
        await File.WriteAllTextAsync(nullFile, "null", TestContext.Current.CancellationToken);

        var run = await RunDiffAsync(a, nullFile);

        Assert.Equal(3, run.ExitCode);
        Assert.Equal("SNAPSHOT_UNPARSEABLE", Parse(run.Stderr).GetProperty("code").GetString());
    }

    [Fact]
    public async Task Diff_FileOverLimit_ExitsThreeWithoutParsing()
    {
        using var dir = new TempDirectory();
        var a = await WriteSnapshotAsync(dir, "a.json", Snapshot());
        var big = dir.Combine("big.json");
        await using (var stream = new FileStream(big, FileMode.CreateNew, FileAccess.Write))
        {
            stream.SetLength((32L * 1024 * 1024) + 1);
        }

        var run = await RunDiffAsync(a, big);

        Assert.Equal(3, run.ExitCode);
        Assert.Equal("SNAPSHOT_TOO_LARGE", Parse(run.Stderr).GetProperty("code").GetString());
    }

    private static NetworkSnapshot Snapshot()
    {
        var gateway = IPAddress.Parse("192.168.1.1");
        var networkInterface = new NetworkInterfaceInfo(
            InterfaceId, 1000, 7, "Ethernet", "Test adapter", 6, 0, OperStatus.Up,
            new IpFamilyState(true, 25, false), null,
            [new InterfaceAddress(IPAddress.Parse("192.168.1.10"), 24)], [gateway], [IPAddress.Parse("192.168.1.2")], "corp.test", null);
        RouteEntry[] routes =
        [
            new(Cidr.Parse("0.0.0.0/0"), gateway, 1000, 281, 3, 4, 100, false, false, true),
            new(Cidr.Parse("192.168.1.0/24"), IPAddress.Any, 1000, 281, 2, 2, 100, false, false, true),
        ];
        return new NetworkSnapshot(
            NetworkSnapshot.CurrentSchemaVersion, Captured, ExecutionContextKind.User, true, [],
            [networkInterface], routes, [], null, null, null);
    }

    private static async Task<string> WriteSnapshotAsync(TempDirectory dir, string name, NetworkSnapshot snapshot)
    {
        var path = dir.Combine(name);
        await File.WriteAllTextAsync(path, CoreJson.SerializeSnapshot(snapshot), TestContext.Current.CancellationToken);
        return path;
    }

    private static JsonElement Parse(string json) => JsonDocument.Parse(json).RootElement.Clone();

    private static async Task<Run> RunSnapshotAsync(INetworkInventory inventory, string? outPath)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var exit = await new SnapshotCommand(inventory, stdout, stderr).RunAsync(outPath, TestContext.Current.CancellationToken);
        return new Run(exit, stdout.ToString(), stderr.ToString());
    }

    private static async Task<Run> RunDiffAsync(string a, string b)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var exit = await new DiffCommand(stdout, stderr).RunAsync(a, b, TestContext.Current.CancellationToken);
        return new Run(exit, stdout.ToString(), stderr.ToString());
    }

    private sealed record Run(int ExitCode, string Stdout, string Stderr);

    private sealed class FakeInventory(NetworkSnapshot snapshot) : INetworkInventory
    {
        public List<CaptureOptions> Requests { get; } = [];

        public Exception? Failure { get; init; }

        public Task<NetworkSnapshot> CaptureAsync(CaptureOptions options, CancellationToken ct)
        {
            Requests.Add(options);
            return Failure is null ? Task.FromResult(snapshot) : Task.FromException<NetworkSnapshot>(Failure);
        }
    }
}
