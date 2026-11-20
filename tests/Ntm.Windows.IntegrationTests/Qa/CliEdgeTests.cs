using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Ntm.Cli;
using Ntm.Cli.Commands;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Policy;
using Ntm.Core.Ports;
using Ntm.Core.Probes;
using Ntm.Core.Serialization;
using Ntm.Windows.IntegrationTests.TestSupport;

namespace Ntm.Windows.IntegrationTests.Qa;

// QA cycle 2: hostile arguments, files and outputs of the ntm CLI. Everything here runs against fakes or temp files except the
// tests carrying Category=Integration, which only read the real OS.
public sealed class CliEdgeTests
{
    private static readonly DateTimeOffset Captured = new(2000, 1, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly Guid InterfaceId = new("11111111-1111-1111-1111-111111111111");
    private static readonly IPAddress Gateway = IPAddress.Parse("192.168.1.1");

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // ---- argument vectors: always exit 2, nothing on stdout, a JSON error envelope on stderr ----

    public static TheoryData<string[]> HostileUsageVectors() => new()
    {
        new[] { "--out", "x" },
        new[] { "-" },
        new[] { "--" },
        new[] { "-h" },
        new[] { "/?" },
        new[] { "SNAPSHOT" },
        new[] { "Snapshot" },
        new[] { " snapshot" },
        new[] { "snapshot " },
        new[] { "snapshot", "--out=x.json" },
        new[] { "snapshot", "--OUT", "x.json" },
        new[] { "snapshot", "-o", "x.json" },
        new[] { "snapshot", "--out" },
        new[] { "snapshot", "--out", "" },
        new[] { "snapshot", "--out", "--out" },
        new[] { "snapshot", "--out", "--id" },
        new[] { "snapshot", "--out", "a.json", "--out", "b.json" },
        new[] { "snapshot", "--out", "a.json", "--out", "a.json" },
        new[] { "snapshot", "extra" },
        new[] { "snapshot", "--" },
        new[] { "diff" },
        new[] { "diff", "a.json" },
        new[] { "diff", "a.json", "b.json", "c.json" },
        new[] { "diff", "--", "a.json", "b.json" },
        new[] { "diff", "-a.json", "b.json" },
        new[] { "route" },
        new[] { "route", "1.1.1.1", "8.8.8.8" },
        new[] { "route", "-1.1.1.1" },
        new[] { "route", "1.1.1.1", "--out", "x" },
        new[] { "validate-policy" },
        new[] { "validate-policy", "a.json", "b.json" },
        new[] { "validate-policy", "--out", "x.json" },
        new[] { "probe", "example.com" },
        new[] { "probe", "https://example.com/" },
        new[] { "probe", "10.0.0.1" },
        new[] { "probe", "--host", "example.com" },
        new[] { "probe", "--url", "https://example.com/" },
        new[] { "probe", "--id" },
        new[] { "probe", "--id", "" },
        new[] { "probe", "--id", "--id", "a" },
        new[] { "probe", "--id", "a", "--id" },
        new[] { "probe", "--id=a" },
        new[] { "probe", "--out", "x.json" },
        new[] { "edge", "extra" },
        new[] { "edge", "--help" },
        new[] { "help", "help" },
        new[] { "help", "--version" },
        new[] { "--version", "--version" },
        new[] { "--version", "snapshot" },
    };

    [Theory]
    [MemberData(nameof(HostileUsageVectors))]
    public async Task RunAsync_HostileArguments_ExitsTwoWithErrorEnvelopeOnly(string[] args)
    {
        var run = await RunProgramAsync(args);

        Assert.Equal(ExitCodes.Usage, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        AssertErrorEnvelope(run.Stderr, "USAGE_ERROR");
    }

    [Theory]
    [InlineData("a\"b")]
    [InlineData("line1\nline2")]
    [InlineData("tab\there")]
    [InlineData("nul\0char")]
    [InlineData("\u001b[31mred")]
    [InlineData("\\\\server\\share")]
    [InlineData("\ud83d\ude00")]
    public async Task RunAsync_UnknownVerbWithControlCharacters_StillEmitsOneValidJsonErrorObject(string verb)
    {
        var run = await RunProgramAsync(verb);

        Assert.Equal(ExitCodes.Usage, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        AssertErrorEnvelope(run.Stderr, "USAGE_ERROR");
    }

    [Fact]
    public async Task RunAsync_HugeUnknownVerb_ExitsTwoWithValidJson()
    {
        var run = await RunProgramAsync(new string('v', 100_000));

        Assert.Equal(ExitCodes.Usage, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        AssertErrorEnvelope(run.Stderr, "USAGE_ERROR");
    }

    [Fact]
    public async Task RunAsync_ManyDuplicateProbeIdsAndAnOption_NeverSucceedsParsingWrongVerb()
    {
        string[] args = ["probe", .. Enumerable.Repeat(new[] { "--id", "a" }, 5000).SelectMany(x => x), "--out", "x.json"];

        var run = await RunProgramAsync(args);

        Assert.Equal(ExitCodes.Usage, run.ExitCode);
        AssertErrorEnvelope(run.Stderr, "USAGE_ERROR");
    }

    [Theory]
    [InlineData("--id", "http://10.0.0.1/")]
    [InlineData("--id", "10.0.0.1")]
    [InlineData("--id", "example.com")]
    [InlineData("--id", "..\\..\\evil")]
    [InlineData("--id", "*")]
    public void Parse_ProbeIdThatLooksLikeAHostOrUrl_IsKeptVerbatimAsAnId(string option, string value)
    {
        var parsed = CliArgs.Parse(["probe", option, value]);

        Assert.True(parsed.IsOk);
        Assert.Equal(CliVerb.Probe, parsed.Args.Verb);
        Assert.Equal([value], parsed.Args.ProbeIds);
        Assert.Empty(parsed.Args.Positionals);
    }

    [Fact]
    public void Parse_OutValueStartingWithSingleDash_IsTakenAsPath()
    {
        var parsed = CliArgs.Parse(["snapshot", "--out", "-weird.json"]);

        Assert.True(parsed.IsOk);
        Assert.Equal("-weird.json", parsed.Args.OutPath);
    }

    // ---- help / version: text, exit 0, no stderr ----

    [Theory]
    [InlineData("help")]
    [InlineData("--help")]
    [InlineData("--version")]
    public async Task RunAsync_HelpAndVersion_ExitZeroWithNothingOnStderr(string verb)
    {
        var run = await RunProgramAsync(verb);

        Assert.Equal(ExitCodes.Ok, run.ExitCode);
        Assert.Equal(string.Empty, run.Stderr);
        Assert.False(string.IsNullOrWhiteSpace(run.Stdout));
    }

    [Fact]
    public async Task RunAsync_Help_DocumentsExitCodesZeroToFour()
    {
        var run = await RunProgramAsync("help");

        Assert.Contains("0 ok", run.Stdout, StringComparison.Ordinal);
        Assert.Contains("1 negative", run.Stdout, StringComparison.Ordinal);
        Assert.Contains("2 usage", run.Stdout, StringComparison.Ordinal);
        Assert.Contains("3 input", run.Stdout, StringComparison.Ordinal);
        Assert.Contains("4 internal", run.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_Help_NeverMentionsWriteCapableVerbs()
    {
        var run = await RunProgramAsync("help");

        foreach (var forbidden in new[] { "apply", "add-route", "delete-route", "set-route", "rollback", "reload" })
        {
            Assert.DoesNotContain(forbidden, run.Stdout, StringComparison.OrdinalIgnoreCase);
        }
    }

    // ---- snapshot --out ----

    [Fact]
    public async Task Snapshot_OutIsExistingDirectory_ExitsThreeAndLeavesNoTempFiles()
    {
        using var dir = new TempDirectory();
        var target = dir.Combine("sub");
        Directory.CreateDirectory(target);
        await File.WriteAllTextAsync(Path.Combine(target, "keep.txt"), "keep", Ct);

        var run = await RunSnapshotAsync(new FakeInventory(Snapshot()), target);

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        AssertErrorEnvelope(run.Stderr, "SNAPSHOT_WRITE_FAILED");
        Assert.True(Directory.Exists(target));
        Assert.Equal(["keep.txt"], Directory.EnumerateFileSystemEntries(target).Select(Path.GetFileName));
        Assert.Equal(["sub"], Directory.EnumerateFileSystemEntries(dir.FullPath).Select(Path.GetFileName));
    }

    [Fact]
    public async Task Snapshot_OutHasTrailingSeparator_ExitsThreeAndWritesNothing()
    {
        using var dir = new TempDirectory();
        var target = dir.Combine("sub");
        Directory.CreateDirectory(target);

        var run = await RunSnapshotAsync(new FakeInventory(Snapshot()), target + Path.DirectorySeparatorChar);

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        AssertErrorEnvelope(run.Stderr, "SNAPSHOT_WRITE_FAILED");
        Assert.Empty(Directory.EnumerateFileSystemEntries(target));
    }

    [Fact]
    public async Task Snapshot_OutIsReadOnlyExistingFile_ExitsThreeKeepsOriginalAndLeavesNoTempFile()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("ro.json");
        await File.WriteAllTextAsync(path, "ORIGINAL", Ct);
        File.SetAttributes(path, FileAttributes.ReadOnly);
        try
        {
            var run = await RunSnapshotAsync(new FakeInventory(Snapshot()), path);

            Assert.Equal(ExitCodes.InputError, run.ExitCode);
            Assert.Equal(string.Empty, run.Stdout);
            AssertErrorEnvelope(run.Stderr, "SNAPSHOT_WRITE_FAILED");
            Assert.Equal("ORIGINAL", await File.ReadAllTextAsync(path, Ct));
            Assert.Equal(["ro.json"], Directory.EnumerateFileSystemEntries(dir.FullPath).Select(Path.GetFileName));
        }
        finally
        {
            File.SetAttributes(path, FileAttributes.Normal);
        }
    }

    [Fact]
    public async Task Snapshot_OutIsLockedByAnotherProcess_ExitsThreeKeepsOriginalAndLeavesNoTempFile()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("locked.json");
        await File.WriteAllTextAsync(path, "ORIGINAL", Ct);

        CliRun run;
        await using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            run = await RunSnapshotAsync(new FakeInventory(Snapshot()), path);
        }

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        AssertErrorEnvelope(run.Stderr, "SNAPSHOT_WRITE_FAILED");
        Assert.Equal("ORIGINAL", await File.ReadAllTextAsync(path, Ct));
        Assert.Equal(["locked.json"], Directory.EnumerateFileSystemEntries(dir.FullPath).Select(Path.GetFileName));
    }

    [Theory]
    [InlineData("a<b.json")]
    [InlineData("a>b.json")]
    [InlineData("a|b.json")]
    [InlineData("a\"b.json")]
    [InlineData("a*b.json")]
    [InlineData("a?b.json")]
    public async Task Snapshot_OutWithInvalidFileNameCharacter_ExitsThreeWithoutCreatingFiles(string name)
    {
        using var dir = new TempDirectory();

        var run = await RunSnapshotAsync(new FakeInventory(Snapshot()), dir.Combine(name));

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        AssertErrorEnvelope(run.Stderr, "SNAPSHOT_WRITE_FAILED");
        Assert.Empty(Directory.EnumerateFileSystemEntries(dir.FullPath));
    }

    [Fact]
    public async Task Snapshot_OutWithEmbeddedNul_ExitsThree()
    {
        using var dir = new TempDirectory();

        var run = await RunSnapshotAsync(new FakeInventory(Snapshot()), dir.Combine("a\0b.json"));

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        AssertErrorEnvelope(run.Stderr, "SNAPSHOT_WRITE_FAILED");
        Assert.Empty(Directory.EnumerateFileSystemEntries(dir.FullPath));
    }

    [Fact]
    public async Task Snapshot_OutWithDotDotSegments_WritesOnlyTheNormalizedTargetAndReportsIt()
    {
        using var dir = new TempDirectory();
        Directory.CreateDirectory(dir.Combine("sub"));
        var requested = dir.Combine("sub", "..", "norm.json");

        var run = await RunSnapshotAsync(new FakeInventory(Snapshot()), requested);

        Assert.Equal(ExitCodes.Ok, run.ExitCode);
        Assert.Equal(dir.Combine("norm.json"), Parse(run.Stdout).GetProperty("path").GetString());
        Assert.Equal(["norm.json", "sub"], Directory.EnumerateFileSystemEntries(dir.FullPath).Select(Path.GetFileName).Order(StringComparer.Ordinal));
        Assert.Empty(Directory.EnumerateFileSystemEntries(dir.Combine("sub")));
    }

    [Fact]
    public async Task Snapshot_OutWithSpacesAndUnicode_WritesExactlyOneFile()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("snap shot \u00e8\u4e2d.json");

        var run = await RunSnapshotAsync(new FakeInventory(Snapshot()), path);

        Assert.Equal(ExitCodes.Ok, run.ExitCode);
        Assert.Equal([Path.GetFileName(path)], Directory.EnumerateFileSystemEntries(dir.FullPath).Select(Path.GetFileName));
    }

    [Fact]
    public async Task Snapshot_OutFile_HasNoByteOrderMarkAndEndsWithValidJson()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("a.json");

        var run = await RunSnapshotAsync(new FakeInventory(Snapshot()), path);

        Assert.Equal(ExitCodes.Ok, run.ExitCode);
        var bytes = await File.ReadAllBytesAsync(path, Ct);
        Assert.False(bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF, "BOM written");
        using var json = JsonDocument.Parse(bytes);
        Assert.Equal(JsonValueKind.Object, json.RootElement.ValueKind);
    }

    [Fact]
    public async Task Snapshot_OutPathAlreadyHoldsLargeFile_IsReplacedAtomicallyWithValidSnapshot()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("a.json");
        await File.WriteAllBytesAsync(path, new byte[1_000_000], Ct);

        var run = await RunSnapshotAsync(new FakeInventory(Snapshot()), path);

        Assert.Equal(ExitCodes.Ok, run.ExitCode);
        Assert.Equal(2, CoreJson.DeserializeSnapshot(await File.ReadAllBytesAsync(path, Ct)).Routes.Count);
        Assert.Equal(["a.json"], Directory.EnumerateFileSystemEntries(dir.FullPath).Select(Path.GetFileName));
    }

    [Fact]
    public async Task Snapshot_IncompleteWithoutOut_StdoutIsStillOneValidSnapshotAndStderrHasEnvelope()
    {
        var incomplete = Snapshot() with { Complete = false, CaptureErrors = ["ROUTES_UNAVAILABLE", "q\"uote\nnewline"] };

        var run = await RunSnapshotAsync(new FakeInventory(incomplete), null);

        Assert.Equal(ExitCodes.Negative, run.ExitCode);
        Assert.False(CoreJson.DeserializeSnapshot(Encoding.UTF8.GetBytes(run.Stdout)).Complete);
        AssertErrorEnvelope(run.Stderr, "SNAPSHOT_INCOMPLETE");
    }

    [Fact]
    public async Task Snapshot_HostileInterfaceNames_StdoutRoundTripsAsOneJsonDocument()
    {
        var hostile = "evil\"\\\n\r\t\u0000\u2028 \ud83d\ude00 </script>";
        var snapshot = Snapshot();
        var nic = snapshot.Interfaces[0] with { FriendlyName = hostile, Description = hostile, DnsSuffix = hostile };

        var run = await RunSnapshotAsync(new FakeInventory(snapshot with { Interfaces = [nic] }), null);

        Assert.Equal(ExitCodes.Ok, run.ExitCode);
        Assert.Equal(string.Empty, run.Stderr);
        var back = CoreJson.DeserializeSnapshot(Encoding.UTF8.GetBytes(run.Stdout));
        Assert.Equal(hostile, back.Interfaces[0].FriendlyName);
    }

    [Fact]
    public async Task Snapshot_CaptureThrowsOperationCanceled_DoesNotWriteAnything()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("a.json");
        var inventory = new FakeInventory(Snapshot()) { Failure = new OperationCanceledException() };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => RunSnapshotAsync(inventory, path));

        Assert.Empty(Directory.EnumerateFileSystemEntries(dir.FullPath));
    }

    [Fact]
    public async Task Snapshot_CaptureFailureMessage_NeverLeaksExceptionText()
    {
        var inventory = new FakeInventory(Snapshot()) { Failure = new InvalidOperationException("SECRET-TOKEN-123 C:\\Users\\victim") };

        var run = await RunSnapshotAsync(inventory, null);

        Assert.Equal(ExitCodes.Internal, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        Assert.DoesNotContain("SECRET-TOKEN-123", run.Stderr, StringComparison.Ordinal);
        Assert.DoesNotContain("victim", run.Stderr, StringComparison.Ordinal);
        AssertErrorEnvelope(run.Stderr, "SNAPSHOT_CAPTURE_FAILED");
    }

    // ---- diff: hostile files ----

    public static TheoryData<string> HostileSnapshotMutations() => new()
    {
        "interfaces-null-element",
        "routes-null-element",
        "captureErrors-null-element",
        "dnsSearchSuffixes-null-element",
        "interfaces-not-array",
        "routes-object",
        "numeric-operStatus",
        "numeric-context",
        "numeric-category",
        "enum-lowercase-context",
        "enum-combination-operStatus",
        "unknown-member",
        "schemaVersion-string",
        "complete-string",
        "complete-null",
        "luid-negative",
        "luid-huge",
        "ifIndex-float",
        "id-not-guid",
        "route-destination-not-cidr",
        "route-nexthop-hostname",
        "route-nexthop-noncanonical",
        "capturedUtc-garbage",
        "interface-null-friendlyName",
        "nested-null-gateway",
        "duplicate-member",
    };

    [Theory]
    [MemberData(nameof(HostileSnapshotMutations))]
    public async Task Diff_HostileSnapshotContent_ExitsThreeUnparseableNeverInternalError(string mutation)
    {
        using var dir = new TempDirectory();
        var good = await WriteSnapshotAsync(dir, "a.json", Snapshot());
        var bad = dir.Combine("bad.json");
        await File.WriteAllTextAsync(bad, Mutate(mutation), Ct);

        var run = await RunProgramAsync("diff", good, bad);

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        AssertErrorEnvelope(run.Stderr, "SNAPSHOT_UNPARSEABLE");
    }

    [Theory]
    [InlineData("")]
    [InlineData("   \n\t ")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("\"snapshot\"")]
    [InlineData("42")]
    [InlineData("true")]
    [InlineData("{\"schemaVersion\":1}")]
    [InlineData("{\"a\":")]
    [InlineData("\u0000\u0000\u0000")]
    [InlineData("// comment\n{}")]
    [InlineData("{\"x\":1,}")]
    public async Task Diff_NonSnapshotJsonText_ExitsThreeUnparseable(string content)
    {
        using var dir = new TempDirectory();
        var good = await WriteSnapshotAsync(dir, "a.json", Snapshot());
        var bad = dir.Combine("bad.json");
        await File.WriteAllTextAsync(bad, content, Ct);

        var run = await RunProgramAsync("diff", bad, good);

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        AssertErrorEnvelope(run.Stderr, "SNAPSHOT_UNPARSEABLE");
    }

    [Fact]
    public async Task Diff_HostileMemberNameInFile_StderrStaysValidJson()
    {
        using var dir = new TempDirectory();
        var good = await WriteSnapshotAsync(dir, "a.json", Snapshot());
        var bad = dir.Combine("bad.json");
        var node = JsonNode.Parse(CoreJson.SerializeSnapshot(Snapshot()))!.AsObject();
        node["ev\"il\n\\\u0001name"] = 1;
        await File.WriteAllTextAsync(bad, node.ToJsonString(), Ct);

        var run = await RunProgramAsync("diff", good, bad);

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        AssertErrorEnvelope(run.Stderr, "SNAPSHOT_UNPARSEABLE");
    }

    [Fact]
    public async Task Diff_DeeplyNestedJson_ExitsThreeInsteadOfCrashing()
    {
        using var dir = new TempDirectory();
        var good = await WriteSnapshotAsync(dir, "a.json", Snapshot());
        var bad = dir.Combine("deep.json");
        await File.WriteAllTextAsync(bad, new string('[', 200_000), Ct);

        var run = await RunProgramAsync("diff", good, bad);

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        AssertErrorEnvelope(run.Stderr, "SNAPSHOT_UNPARSEABLE");
    }

    [Fact]
    public async Task Diff_FileOfExactlyTheSizeLimit_IsReadNotRejectedAsTooLarge()
    {
        using var dir = new TempDirectory();
        var good = await WriteSnapshotAsync(dir, "a.json", Snapshot());
        var exact = dir.Combine("exact.json");
        await using (var stream = new FileStream(exact, FileMode.CreateNew, FileAccess.Write))
        {
            stream.SetLength(DiffCommand.MaxFileBytes);
        }

        var run = await RunProgramAsync("diff", good, exact);

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        AssertErrorEnvelope(run.Stderr, "SNAPSHOT_UNPARSEABLE");
    }

    [Fact]
    public async Task Diff_FirstFileTooLarge_ReportsItWithoutTouchingTheSecond()
    {
        using var dir = new TempDirectory();
        var big = dir.Combine("big.json");
        await using (var stream = new FileStream(big, FileMode.CreateNew, FileAccess.Write))
        {
            stream.SetLength(DiffCommand.MaxFileBytes + 1);
        }

        var run = await RunProgramAsync("diff", big, dir.Combine("missing.json"));

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        AssertErrorEnvelope(run.Stderr, "SNAPSHOT_TOO_LARGE");
    }

    [Fact]
    public async Task Diff_PathIsDirectory_ExitsThreeUnreadable()
    {
        using var dir = new TempDirectory();
        var good = await WriteSnapshotAsync(dir, "a.json", Snapshot());
        Directory.CreateDirectory(dir.Combine("folder"));

        var run = await RunProgramAsync("diff", good, dir.Combine("folder"));

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        AssertErrorEnvelope(run.Stderr, "SNAPSHOT_UNREADABLE");
    }

    [Fact]
    public async Task Diff_FileLockedExclusively_ExitsThreeUnreadable()
    {
        using var dir = new TempDirectory();
        var good = await WriteSnapshotAsync(dir, "a.json", Snapshot());
        var locked = await WriteSnapshotAsync(dir, "locked.json", Snapshot());

        CliRun run;
        await using (new FileStream(locked, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            run = await RunProgramAsync("diff", good, locked);
        }

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        AssertErrorEnvelope(run.Stderr, "SNAPSHOT_UNREADABLE");
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("a\0b.json")]
    [InlineData("a<b>.json")]
    [InlineData("*.json")]
    public async Task Diff_UnusablePath_ExitsThreeUnreadable(string path)
    {
        using var dir = new TempDirectory();
        var good = await WriteSnapshotAsync(dir, "a.json", Snapshot());

        var run = await RunProgramAsync("diff", good, path);

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        AssertErrorEnvelope(run.Stderr, "SNAPSHOT_UNREADABLE");
    }

    [Fact]
    public async Task Diff_Utf8ByteOrderMarkFile_IsNeverAnInternalError()
    {
        using var dir = new TempDirectory();
        var good = await WriteSnapshotAsync(dir, "a.json", Snapshot());
        var bom = dir.Combine("bom.json");
        await File.WriteAllTextAsync(bom, CoreJson.SerializeSnapshot(Snapshot()), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true), Ct);

        var run = await RunProgramAsync("diff", good, bom);

        Assert.NotEqual(ExitCodes.Internal, run.ExitCode);
        Assert.Contains(run.ExitCode, new[] { ExitCodes.Ok, ExitCodes.InputError });
        if (run.ExitCode == ExitCodes.InputError)
        {
            AssertErrorEnvelope(run.Stderr, "SNAPSHOT_UNPARSEABLE");
        }
    }

    [Fact]
    public async Task Diff_Utf16File_ExitsThreeUnparseable()
    {
        using var dir = new TempDirectory();
        var good = await WriteSnapshotAsync(dir, "a.json", Snapshot());
        var utf16 = dir.Combine("utf16.json");
        await File.WriteAllTextAsync(utf16, CoreJson.SerializeSnapshot(Snapshot()), Encoding.Unicode, Ct);

        var run = await RunProgramAsync("diff", good, utf16);

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        AssertErrorEnvelope(run.Stderr, "SNAPSHOT_UNPARSEABLE");
    }

    [Fact]
    public async Task Diff_MaxSizeValidSnapshotWithManyRoutes_StillParsesAndComparesToItself()
    {
        using var dir = new TempDirectory();
        var routes = Enumerable.Range(0, 20_000)
            .Select(i => new RouteEntry(Cidr.Parse($"10.{(i >> 8) & 255}.{i & 255}.0/24"), Gateway, 1000, 281, 3, 4, 100, false, false, true))
            .ToArray();
        var path = await WriteSnapshotAsync(dir, "big.json", Snapshot() with { Routes = routes });

        var run = await RunProgramAsync("diff", path, path);

        Assert.Equal(ExitCodes.Ok, run.ExitCode);
        Assert.Empty(Parse(run.Stdout).GetProperty("changes").EnumerateArray());
        Assert.Equal(string.Empty, run.Stderr);
    }

    [Fact]
    public async Task Diff_ChangedSnapshots_StdoutIsExactlyOneJsonObjectAndStderrIsEmpty()
    {
        using var dir = new TempDirectory();
        var before = Snapshot();
        var a = await WriteSnapshotAsync(dir, "a.json", before);
        var b = await WriteSnapshotAsync(dir, "b.json", before with { Routes = [] });

        var run = await RunProgramAsync("diff", a, b);

        Assert.Equal(ExitCodes.Negative, run.ExitCode);
        Assert.Equal(string.Empty, run.Stderr);
        Assert.Equal(JsonValueKind.Object, Parse(run.Stdout).ValueKind);
    }

    [Fact]
    public async Task Diff_WritesNothingToDisk()
    {
        using var dir = new TempDirectory();
        var a = await WriteSnapshotAsync(dir, "a.json", Snapshot());
        var b = await WriteSnapshotAsync(dir, "b.json", Snapshot() with { Routes = [] });
        var before = Directory.EnumerateFileSystemEntries(dir.FullPath).Order(StringComparer.Ordinal).ToArray();

        await RunProgramAsync("diff", a, b);

        Assert.Equal(before, Directory.EnumerateFileSystemEntries(dir.FullPath).Order(StringComparer.Ordinal).ToArray());
    }

    // ---- route: hostile destinations ----

    [Theory]
    [InlineData("localhost")]
    [InlineData("example.com")]
    [InlineData("www.example.com.")]
    [InlineData("http://1.1.1.1")]
    [InlineData("https://1.1.1.1/")]
    [InlineData("1.1.1.1:443")]
    [InlineData("1.1.1.1/32")]
    [InlineData("1.1.1.1 extra")]
    [InlineData("1.1.1.1,8.8.8.8")]
    [InlineData("1.1.1.256")]
    [InlineData("1.1.1.-1")]
    [InlineData("-1")]
    [InlineData("1.1.1.")]
    [InlineData(".1.1.1")]
    [InlineData("1..1.1")]
    [InlineData("1.1.1.1.1")]
    [InlineData(" ")]
    [InlineData("\t")]
    [InlineData("::1::")]
    [InlineData("::g")]
    [InlineData("12345")]
    [InlineData("4294967296")]
    [InlineData("0x01010101")]
    [InlineData("\uff11.\uff11.\uff11.\uff11")]
    [InlineData("1.1.1.1\0")]
    [InlineData("1.1.1.1\n")]
    public async Task Route_NotAPlainIpAddress_ExitsTwoWithoutCapturingOrQuerying(string text)
    {
        var fixture = new RouteFixture(RouteSnapshot(), new BestRouteResult(true, 1000, Gateway, null, 0));

        var exit = await fixture.RunAsync(text);

        Assert.Equal(ExitCodes.Usage, exit);
        Assert.Equal(string.Empty, fixture.Stdout.ToString());
        AssertErrorEnvelope(fixture.Stderr.ToString(), "USAGE_ERROR");
        Assert.Empty(fixture.Inventory.Requests);
        Assert.Empty(fixture.Query.Destinations);
    }

    [Theory]
    [InlineData("fe80::1%")]
    [InlineData("fe80::1%11")]
    [InlineData("fe80::1%eth0")]
    [InlineData("fe80::1%0")]
    [InlineData("fe80::1%4294967295")]
    [InlineData("::ffff:1.1.1.1")]
    [InlineData("[::1]")]
    [InlineData("0x7f.0.0.1")]
    [InlineData("1.1.1.01")]
    [InlineData("0.0.0.0")]
    [InlineData("255.255.255.255")]
    [InlineData("224.0.0.1")]
    [InlineData("127.0.0.1")]
    [InlineData("::")]
    [InlineData("::1")]
    [InlineData("ff02::1")]
    public async Task Route_ExoticButParsableAddress_NeverCrashesAndOutputsStayJson(string text)
    {
        var fixture = new RouteFixture(RouteSnapshot(), new BestRouteResult(false, 0, null, null, 1168));

        var exit = await fixture.RunAsync(text);

        Assert.Contains(exit, new[] { ExitCodes.Ok, ExitCodes.Negative, ExitCodes.Usage });
        if (fixture.Stdout.ToString().Length > 0)
        {
            Assert.Equal(JsonValueKind.Object, Parse(fixture.Stdout.ToString()).ValueKind);
        }

        if (fixture.Stderr.ToString().Length > 0)
        {
            AssertErrorEnvelope(fixture.Stderr.ToString(), "USAGE_ERROR");
        }
    }

    [Fact]
    public async Task Route_ScopedIpv6LinkLocal_ReportsDestinationAsParsableIpAndSelectsOnLinkPrefix()
    {
        var fixture = new RouteFixture(RouteSnapshot(), new BestRouteResult(true, 1000, IPAddress.IPv6Any, null, 0));

        var exit = await fixture.RunAsync("fe80::1%11");

        Assert.Equal(ExitCodes.Ok, exit);
        var root = Parse(fixture.Stdout.ToString());
        Assert.True(IPAddress.TryParse(root.GetProperty("destination").GetString(), out var reported));
        Assert.Equal(IPAddress.Parse("fe80::1").GetAddressBytes(), reported.GetAddressBytes());
        Assert.Equal("fe80::/64", root.GetProperty("prefix").GetString());
    }

    [Fact]
    public async Task Route_NativeNotFound_ReportsFoundFalseWithNullNativeFieldsAndExitsOne()
    {
        var fixture = new RouteFixture(RouteSnapshot(), new BestRouteResult(false, 99, Gateway, Gateway, 1168));

        var exit = await fixture.RunAsync("203.0.113.9");

        Assert.Equal(ExitCodes.Negative, exit);
        var root = Parse(fixture.Stdout.ToString());
        Assert.False(root.GetProperty("found").GetBoolean());
        Assert.Equal(JsonValueKind.Null, root.GetProperty("nativeInterfaceLuid").ValueKind);
        Assert.Equal(JsonValueKind.Null, root.GetProperty("nativeNextHop").ValueKind);
        Assert.False(root.GetProperty("agreement").GetBoolean());
        Assert.Equal(string.Empty, fixture.Stderr.ToString());
    }

    [Fact]
    public async Task Route_EmptyInventoryAndNativeFound_ExitsZeroWithAgreementFalse()
    {
        var empty = RouteSnapshot() with { Interfaces = [], Routes = [] };
        var fixture = new RouteFixture(empty, new BestRouteResult(true, 1000, Gateway, null, 0));

        var exit = await fixture.RunAsync("1.1.1.1");

        Assert.Equal(ExitCodes.Ok, exit);
        var root = Parse(fixture.Stdout.ToString());
        Assert.False(root.GetProperty("agreement").GetBoolean());
        Assert.Equal(JsonValueKind.Null, root.GetProperty("interfaceName").ValueKind);
    }

    [Fact]
    public async Task Route_NativeRejectsDestination_WritesNothingToStdout()
    {
        var fixture = new RouteFixture(RouteSnapshot(), null);

        var exit = await fixture.RunAsync("0.0.0.0");

        Assert.Equal(ExitCodes.Usage, exit);
        Assert.Equal(string.Empty, fixture.Stdout.ToString());
        AssertErrorEnvelope(fixture.Stderr.ToString(), "USAGE_ERROR");
    }

    [Fact]
    public async Task Route_HostileInterfaceName_StdoutIsStillValidJson()
    {
        var snapshot = RouteSnapshot();
        var nic = snapshot.Interfaces[0] with { FriendlyName = "x\"\n\\\u0001</>" };
        var fixture = new RouteFixture(snapshot with { Interfaces = [nic] }, new BestRouteResult(true, 1000, Gateway, null, 0));

        var exit = await fixture.RunAsync("1.1.1.1");

        Assert.Equal(ExitCodes.Ok, exit);
        Assert.Equal("x\"\n\\\u0001</>", Parse(fixture.Stdout.ToString()).GetProperty("interfaceName").GetString());
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Route_ProgramWithHostnameOrUrl_ExitsTwoWithoutTouchingTheOs()
    {
        foreach (var text in new[] { "localhost", "https://1.1.1.1/", "1.1.1.1/32" })
        {
            var run = await RunProgramAsync("route", text);

            Assert.Equal(ExitCodes.Usage, run.ExitCode);
            Assert.Equal(string.Empty, run.Stdout);
            AssertErrorEnvelope(run.Stderr, "USAGE_ERROR");
        }
    }

    // ---- validate-policy ----

    [Fact]
    public async Task ValidatePolicy_NonexistentFile_ExitsThreeWithErrorOnlyOnStderr()
    {
        using var dir = new TempDirectory();

        var run = await RunProgramAsync("validate-policy", dir.Combine("nope.json"));

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        AssertErrorEnvelope(run.Stderr, null);
    }

    [Fact]
    public async Task ValidatePolicy_NonexistentDirectoryAndVeryLongPath_ExitsThreeNeverInternal()
    {
        using var dir = new TempDirectory();
        var longPath = Path.Combine(dir.FullPath, new string('d', 200), new string('e', 200), "p.json");

        var run = await RunProgramAsync("validate-policy", longPath);

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        AssertErrorEnvelope(run.Stderr, null);
    }

    [Fact]
    public async Task ValidatePolicy_PathIsDirectory_ExitsThree()
    {
        using var dir = new TempDirectory();

        var run = await RunProgramAsync("validate-policy", dir.FullPath);

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        AssertErrorEnvelope(run.Stderr, null);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task ValidatePolicy_EmptyOrBlankPathArgument_IsUserErrorNotInternalError(string path)
    {
        var run = await RunProgramAsync("validate-policy", path);

        Assert.Contains(run.ExitCode, new[] { ExitCodes.Usage, ExitCodes.InputError });
        Assert.Equal(string.Empty, run.Stdout);
        AssertErrorEnvelope(run.Stderr, null);
    }

    [Theory]
    [InlineData("a\0b.json")]
    [InlineData("a<b>.json")]
    [InlineData("*.json")]
    [InlineData("a|b.json")]
    public async Task ValidatePolicy_InvalidPathCharacters_ExitsThree(string name)
    {
        using var dir = new TempDirectory();

        var run = await RunProgramAsync("validate-policy", dir.FullPath + Path.DirectorySeparatorChar + name);

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        AssertErrorEnvelope(run.Stderr, null);
    }

    [Fact]
    public async Task ValidatePolicy_EmptyFile_IsNeverValidAndNeverInternalError()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("empty.json");
        await File.WriteAllBytesAsync(path, [], Ct);

        var run = await RunProgramAsync("validate-policy", path);

        Assert.Contains(run.ExitCode, new[] { ExitCodes.Negative, ExitCodes.InputError });
        AssertErrorEnvelopeOrReport(run);
    }

    [Fact]
    public async Task ValidatePolicy_FileOverSizeCap_ExitsThree()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("big.json");
        await File.WriteAllBytesAsync(path, Encoding.UTF8.GetBytes("{\"pad\":\"" + new string('x', 400 * 1024) + "\"}"), Ct);

        var run = await RunProgramAsync("validate-policy", path);

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        AssertErrorEnvelope(run.Stderr, null);
    }

    public static TheoryData<string> HostilePolicyTexts() => new()
    {
        "null",
        "[]",
        "{}",
        "\"policy\"",
        "42",
        "true",
        "{\"schemaVersion\":1}",
        "{\"schemaVersion\":\"1\",\"mode\":1}",
        "{\"mode\":\"ApprovedRoutes\"}",
        "{\"mode\":2,\"killSwitch\":false}",
        "{\"a\":",
        "\u0000",
        "\ufeff{}",
        "{\"policyId\":\"a\",\"policyId\":\"b\"}",
        "{\"__proto__\":{\"mode\":\"ApprovedRoutes\"}}",
    };

    [Theory]
    [MemberData(nameof(HostilePolicyTexts))]
    public async Task ValidatePolicy_HostileContent_ExitsOneAsInvalidWithDiagnosticsOnly(string content)
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("p.json");
        await File.WriteAllTextAsync(path, content, Ct);

        var run = await RunProgramAsync("validate-policy", path);

        Assert.Equal(ExitCodes.Negative, run.ExitCode);
        Assert.Equal(string.Empty, run.Stderr);
        var root = Parse(run.Stdout);
        Assert.False(root.GetProperty("valid").GetBoolean());
        Assert.Equal("DiagnosticsOnly", root.GetProperty("mode").GetString());
        Assert.True(root.GetProperty("issues").GetArrayLength() > 0);
    }

    [Fact]
    public async Task ValidatePolicy_DeeplyNestedJson_ExitsOneNeverInternalError()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("deep.json");
        await File.WriteAllTextAsync(path, new string('[', 100_000), Ct);

        var run = await RunProgramAsync("validate-policy", path);

        Assert.Equal(ExitCodes.Negative, run.ExitCode);
        Assert.False(Parse(run.Stdout).GetProperty("valid").GetBoolean());
    }

    [Fact]
    public async Task ValidatePolicy_InvalidUtf8Bytes_ExitsOneNeverInternalError()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("bad-utf8.json");
        await File.WriteAllBytesAsync(path, [0x7B, 0x22, 0xC3, 0x28, 0xFF, 0xFE, 0x22, 0x3A, 0x31, 0x7D], Ct);

        var run = await RunProgramAsync("validate-policy", path);

        Assert.Equal(ExitCodes.Negative, run.ExitCode);
        Assert.False(Parse(run.Stdout).GetProperty("valid").GetBoolean());
    }

    [Fact]
    public async Task ValidatePolicy_Utf16EncodedExample_ExitsOneAsInvalid()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("utf16.json");
        await File.WriteAllTextAsync(path, await File.ReadAllTextAsync(Example("diagnostics-only.json"), Ct), Encoding.Unicode, Ct);

        var run = await RunProgramAsync("validate-policy", path);

        Assert.Equal(ExitCodes.Negative, run.ExitCode);
        Assert.False(Parse(run.Stdout).GetProperty("valid").GetBoolean());
    }

    [Theory]
    [InlineData("approved-routes-inert.json")]
    [InlineData("diagnostics-only.json")]
    public async Task ValidatePolicy_InertExample_PrintsSingleJsonDocumentWithNothingOnStderr(string file)
    {
        var run = await RunProgramAsync("validate-policy", Example(file));

        Assert.Equal(ExitCodes.Ok, run.ExitCode);
        Assert.Equal(string.Empty, run.Stderr);
        Assert.Equal(JsonValueKind.Object, Parse(run.Stdout).ValueKind);
    }

    [Fact]
    public async Task ValidatePolicy_ApprovedRoutesPolicyWithKillSwitchOffAndFutureAuthorization_CliStillReportsDiagnosticsOnly()
    {
        using var dir = new TempDirectory();
        var node = JsonNode.Parse(await File.ReadAllTextAsync(Example("approved-routes-inert.json"), Ct))!.AsObject();
        node["killSwitch"] = false;
        node["authorization"]!["validUntilUtc"] = DateTimeOffset.UtcNow.AddHours(12).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
        var path = dir.Combine("armed.json");
        await File.WriteAllTextAsync(path, node.ToJsonString(), Ct);

        var run = await RunProgramAsync("validate-policy", path);

        // D7: the CLI has no admin cap, so whatever the file says it can never report an effective mode that writes routes.
        Assert.Contains(run.ExitCode, new[] { ExitCodes.Ok, ExitCodes.Negative });
        Assert.Equal("DiagnosticsOnly", Parse(run.Stdout).GetProperty("mode").GetString());
    }

    [Fact]
    public async Task ValidatePolicy_Example_IsNotModifiedAndNoSiblingFilesAppear()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("p.json");
        File.Copy(Example("diagnostics-only.json"), path);
        var before = await File.ReadAllBytesAsync(path, Ct);
        var stamp = File.GetLastWriteTimeUtc(path);

        await RunProgramAsync("validate-policy", path);

        Assert.Equal(before, await File.ReadAllBytesAsync(path, Ct));
        Assert.Equal(stamp, File.GetLastWriteTimeUtc(path));
        Assert.Equal(["p.json"], Directory.EnumerateFileSystemEntries(dir.FullPath).Select(Path.GetFileName));
    }

    [Fact]
    public async Task ValidatePolicy_LockedFile_ExitsThree()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("p.json");
        File.Copy(Example("diagnostics-only.json"), path);

        CliRun run;
        await using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            run = await RunProgramAsync("validate-policy", path);
        }

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        AssertErrorEnvelope(run.Stderr, null);
    }

    // ---- probe: policy ids only ----

    [Theory]
    [InlineData("http://10.0.0.1/")]
    [InlineData("https://example.com")]
    [InlineData("10.0.0.1")]
    [InlineData("example.com")]
    [InlineData("example.com:443")]
    [InlineData("..\\..\\evil")]
    [InlineData("*")]
    [InlineData("A")]
    [InlineData("a ")]
    [InlineData(" a")]
    [InlineData("")]
    [InlineData("a\0")]
    public async Task Probe_IdNotExactlyInPolicy_ExitsOneAndRunsNothing(string id)
    {
        var run = await RunProbeAsync(Policy(UserTarget("a")), [id]);

        Assert.Equal(ExitCodes.Negative, run.ExitCode);
        Assert.Empty(run.Runner.Requests);
        Assert.Equal("PROBE_NOT_IN_POLICY", Parse(run.Stdout).GetProperty("code").GetString());
        Assert.Empty(Parse(run.Stdout).GetProperty("results").EnumerateArray());
        AssertErrorEnvelope(run.Stderr, "PROBE_NOT_IN_POLICY");
    }

    [Fact]
    public async Task Probe_RequestedIdMatchingHostOfTarget_IsNotAcceptedAsId()
    {
        var run = await RunProbeAsync(Policy(UserTarget("a")), ["x-service.example.invalid"]);

        Assert.Equal(ExitCodes.Negative, run.ExitCode);
        Assert.Empty(run.Runner.Requests);
    }

    [Fact]
    public async Task Probe_AnyRun_OnlyPassesPolicyTargetsToRunner()
    {
        var run = await RunProbeAsync(Policy(UserTarget("a"), UserTarget("b")), ["b", "a"]);

        Assert.Equal(ExitCodes.Ok, run.ExitCode);
        Assert.Equal(["b", "a"], run.Runner.Requests.Select(r => r.Target.Id));
        foreach (var request in run.Runner.Requests)
        {
            Assert.Equal("x-service.example.invalid", request.Target.Host);
            Assert.Equal(443, request.Target.Port);
        }
    }

    [Fact]
    public async Task Probe_PolicyWithOnlyServiceTargetsAndNoIds_RunsNothingAndExitsZero()
    {
        var run = await RunProbeAsync(Policy(ServiceTarget("s1"), ServiceTarget("s2")), []);

        Assert.Equal(ExitCodes.Ok, run.ExitCode);
        Assert.Empty(run.Runner.Requests);
        var results = Parse(run.Stdout).GetProperty("results").EnumerateArray().ToArray();
        Assert.Equal(2, results.Length);
        Assert.All(results, r => Assert.Equal("SKIPPED_CONTEXT", r.GetProperty("code").GetString()));
    }

    [Fact]
    public async Task Probe_ManyDuplicateIds_RunEachTargetOnce()
    {
        var run = await RunProbeAsync(Policy(UserTarget("a")), [.. Enumerable.Repeat("a", 10_000)]);

        Assert.Equal(ExitCodes.Ok, run.ExitCode);
        Assert.Single(run.Runner.Requests);
    }

    [Fact]
    public async Task Probe_RunnerReportsHostileOutcomeForEveryTarget_ExitsOneWithOneValidJsonDocument()
    {
        var runner = new FakeProbeRunner { Outcomes = { ["a"] = ProbeOutcome.TlsValidationFailed, ["b"] = ProbeOutcome.ProbeTimeout } };

        var run = await RunProbeAsync(Policy(UserTarget("a"), UserTarget("b")), [], runner);

        Assert.Equal(ExitCodes.Negative, run.ExitCode);
        Assert.Equal(string.Empty, run.Stderr);
        Assert.Equal(2, Parse(run.Stdout).GetProperty("results").GetArrayLength());
    }

    [Fact]
    public async Task Probe_InvalidPolicy_StdoutAndStderrCarryTheSameCode()
    {
        var run = await RunProbeAsync(PolicyLoader.Load(new PolicySourceData(PolicySourceStatus.NotFound, default, SignatureStatus.NotPresent), null, Captured), []);

        Assert.Equal(ExitCodes.Negative, run.ExitCode);
        var code = Parse(run.Stdout).GetProperty("code").GetString();
        AssertErrorEnvelope(run.Stderr, code);
        Assert.Empty(run.Runner.Requests);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Probe_ProgramWithUrlAsId_ExitsOneAndRunsNoProbe()
    {
        var run = await RunProgramAsync("probe", "--id", "https://evil.example/", "--id", "10.0.0.1");

        Assert.Equal(ExitCodes.Negative, run.ExitCode);
        var code = Parse(run.Stdout).GetProperty("code").GetString();
        Assert.Contains(code, new[] { "PROBE_NOT_IN_POLICY", "NO_APPROVAL", "NO_PROBES", "POLICY_INVALID" });
        Assert.Empty(Parse(run.Stdout).GetProperty("results").EnumerateArray());
        AssertErrorEnvelope(run.Stderr, code);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Probe_ProgramWithPositionalHost_ExitsTwoBeforeAnyIo()
    {
        var run = await RunProgramAsync("probe", "example.com");

        Assert.Equal(ExitCodes.Usage, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
    }

    // ---- edge ----

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Edge_Program_ExitsZeroWithSingleJsonDocumentAndEmptyStderr()
    {
        var run = await RunProgramAsync("edge");

        Assert.Equal(ExitCodes.Ok, run.ExitCode);
        Assert.Equal(string.Empty, run.Stderr);
        var root = Parse(run.Stdout);
        Assert.Equal(JsonValueKind.Object, root.GetProperty("machine").ValueKind);
        Assert.Equal(JsonValueKind.Object, root.GetProperty("user").ValueKind);
    }

    // ---- snapshot live (read-only) ----

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Snapshot_ProgramOutIsDirectory_ExitsThreeAfterReadOnlyCapture()
    {
        using var dir = new TempDirectory();

        var run = await RunProgramAsync("snapshot", "--out", dir.FullPath);

        if (run.ExitCode == ExitCodes.Internal)
        {
            Assert.Skip("The machine could not capture an inventory.");
        }

        Assert.Equal(ExitCodes.InputError, run.ExitCode);
        Assert.Equal(string.Empty, run.Stdout);
        AssertErrorEnvelope(run.Stderr, "SNAPSHOT_WRITE_FAILED");
        Assert.Empty(Directory.EnumerateFileSystemEntries(dir.FullPath));
    }

    // ---- helpers ----

    private static string Example(string file) => RepoRoot.Combine("policies", "examples", file);

    private static string Mutate(string mutation)
    {
        var node = JsonNode.Parse(CoreJson.SerializeSnapshot(Snapshot()))!.AsObject();
        var nic = node["interfaces"]![0]!.AsObject();
        var route = node["routes"]![0]!.AsObject();
        switch (mutation)
        {
            case "interfaces-null-element": node["interfaces"] = Arr(null, nic.DeepClone()); break;
            case "routes-null-element": node["routes"] = Arr(null, route.DeepClone()); break;
            case "captureErrors-null-element": node["captureErrors"] = Arr([null]); break;
            case "dnsSearchSuffixes-null-element": node["dnsSearchSuffixes"] = Arr([null]); break;
            case "interfaces-not-array": node["interfaces"] = "none"; break;
            case "routes-object": node["routes"] = new JsonObject(); break;
            case "numeric-operStatus": nic["operStatus"] = 1; break;
            case "numeric-context": node["context"] = 1; break;
            case "numeric-category": nic["category"] = 2; break;
            case "enum-lowercase-context": node["context"] = "user"; break;
            case "enum-combination-operStatus": nic["operStatus"] = "Up, Down"; break;
            case "unknown-member": node["zzz"] = 1; break;
            case "schemaVersion-string": node["schemaVersion"] = "1"; break;
            case "complete-string": node["complete"] = "yes"; break;
            case "complete-null": node["complete"] = null; break;
            case "luid-negative": nic["luid"] = -1; break;
            case "luid-huge": nic["luid"] = JsonNode.Parse("18446744073709551616"); break;
            case "ifIndex-float": nic["ifIndex"] = 1.5; break;
            case "id-not-guid": nic["id"] = "not-a-guid"; break;
            case "route-destination-not-cidr": route["destination"] = "1.1.1.1"; break;
            case "route-nexthop-hostname": route["nextHop"] = "gateway.example.com"; break;
            case "route-nexthop-noncanonical": route["nextHop"] = "192.168.001.001"; break;
            case "capturedUtc-garbage": node["capturedUtc"] = "yesterday"; break;
            case "interface-null-friendlyName": nic["friendlyName"] = null; break;
            case "nested-null-gateway": nic["gateways"] = Arr([null]); break;
            case "duplicate-member":
                return node.ToJsonString().Replace("\"complete\":true", "\"complete\":true,\"complete\":true", StringComparison.Ordinal);
            default: throw new ArgumentOutOfRangeException(nameof(mutation), mutation, null);
        }

        return node.ToJsonString();
    }

    private static JsonArray Arr(params JsonNode?[] items) => new(items);

    private static void AssertErrorEnvelope(string stderr, string? code)
    {
        using var json = JsonDocument.Parse(stderr);
        var root = json.RootElement;
        Assert.Equal(JsonValueKind.Object, root.ValueKind);
        Assert.False(root.GetProperty("ok").GetBoolean());
        Assert.False(string.IsNullOrWhiteSpace(root.GetProperty("code").GetString()));
        Assert.Equal(JsonValueKind.String, root.GetProperty("message").ValueKind);
        if (code is not null)
        {
            Assert.Equal(code, root.GetProperty("code").GetString());
        }
    }

    private static void AssertErrorEnvelopeOrReport(CliRun run)
    {
        if (run.ExitCode == ExitCodes.InputError)
        {
            AssertErrorEnvelope(run.Stderr, null);
        }
        else
        {
            Assert.False(Parse(run.Stdout).GetProperty("valid").GetBoolean());
        }
    }

    private static JsonElement Parse(string json) => JsonDocument.Parse(json).RootElement.Clone();

    private static async Task<CliRun> RunProgramAsync(params string[] args)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var exit = await CliProgram.RunAsync(args, stdout, stderr);
        return new CliRun(exit, stdout.ToString(), stderr.ToString());
    }

    private static async Task<CliRun> RunSnapshotAsync(INetworkInventory inventory, string? outPath)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var exit = await new SnapshotCommand(inventory, stdout, stderr).RunAsync(outPath, Ct);
        return new CliRun(exit, stdout.ToString(), stderr.ToString());
    }

    private static async Task<string> WriteSnapshotAsync(TempDirectory dir, string name, NetworkSnapshot snapshot)
    {
        var path = dir.Combine(name);
        await File.WriteAllTextAsync(path, CoreJson.SerializeSnapshot(snapshot), Ct);
        return path;
    }

    private static NetworkSnapshot Snapshot()
    {
        var networkInterface = new NetworkInterfaceInfo(
            InterfaceId, 1000, 7, "Ethernet", "Test adapter", 6, 0, OperStatus.Up,
            new IpFamilyState(true, 25, false), null,
            [new InterfaceAddress(IPAddress.Parse("192.168.1.10"), 24)], [Gateway], [IPAddress.Parse("192.168.1.2")], "corp.test", null);
        RouteEntry[] routes =
        [
            new(Cidr.Parse("0.0.0.0/0"), Gateway, 1000, 281, 3, 4, 100, false, false, true),
            new(Cidr.Parse("192.168.1.0/24"), IPAddress.Any, 1000, 281, 2, 2, 100, false, false, true),
        ];
        return new NetworkSnapshot(
            NetworkSnapshot.CurrentSchemaVersion, Captured, ExecutionContextKind.User, true, [],
            [networkInterface], routes, [], null, null, null);
    }

    private static NetworkSnapshot RouteSnapshot()
    {
        var nic = new NetworkInterfaceInfo(
            InterfaceId, 1000, 11, "Ethernet", "Test adapter", 6, 0, OperStatus.Up,
            new IpFamilyState(true, 25, false), new IpFamilyState(true, 25, false), [], [], [], string.Empty, null);
        RouteEntry[] routes =
        [
            new(Cidr.Parse("0.0.0.0/0"), Gateway, 1000, 0, 3, 0, 0, false, false, true),
            new(Cidr.Parse("::/0"), IPAddress.IPv6Any, 1000, 0, 3, 0, 0, false, false, true),
            new(Cidr.Parse("fe80::/64"), IPAddress.IPv6Any, 1000, 256, 2, 0, 0, false, false, true),
        ];
        return new NetworkSnapshot(
            NetworkSnapshot.CurrentSchemaVersion, Captured, ExecutionContextKind.User, true, [], [nic], routes, [], null, null, null);
    }

    private static async Task<ProbeRun> RunProbeAsync(JsonObject policy, string[] ids, FakeProbeRunner? runner = null) =>
        await RunProbeAsync(LoadPolicy(policy), ids, runner);

    private static async Task<ProbeRun> RunProbeAsync(PolicyValidationResult policy, string[] ids, FakeProbeRunner? runner = null)
    {
        runner ??= new FakeProbeRunner();
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var exit = await new ProbeCommand(new FakePolicy(policy), runner, stdout, stderr).RunAsync(ids, Ct);
        return new ProbeRun(exit, stdout.ToString(), stderr.ToString(), runner);
    }

    private static PolicyValidationResult LoadPolicy(JsonObject policy) =>
        PolicyLoader.Load(new PolicySourceData(PolicySourceStatus.Ok, JsonSerializer.SerializeToUtf8Bytes(policy), SignatureStatus.NotPresent), null, Captured);

    private static JsonObject Policy(params JsonObject[] targets)
    {
        var root = JsonNode.Parse(File.ReadAllBytes(Example("approved-routes-inert.json")))!.AsObject();
        root["health"]!["targets"] = new JsonArray([.. targets]);
        return root;
    }

    private static JsonObject UserTarget(string id) => Target(id, "User");

    private static JsonObject ServiceTarget(string id) => Target(id, "Service");

    private static JsonObject Target(string id, string context) => new()
    {
        ["id"] = id,
        ["owner"] = "X",
        ["protocol"] = "Https",
        ["host"] = "x-service.example.invalid",
        ["port"] = 443,
        ["path"] = "/",
        ["context"] = context,
        ["expect"] = "Reachable",
    };

    private sealed record CliRun(int ExitCode, string Stdout, string Stderr);

    private sealed record ProbeRun(int ExitCode, string Stdout, string Stderr, FakeProbeRunner Runner);

    private sealed class FakeInventory(NetworkSnapshot snapshot) : INetworkInventory
    {
        public Exception? Failure { get; init; }

        public Task<NetworkSnapshot> CaptureAsync(CaptureOptions options, CancellationToken ct) =>
            Failure is null ? Task.FromResult(snapshot) : Task.FromException<NetworkSnapshot>(Failure);
    }

    private sealed class RouteFixture(NetworkSnapshot snapshot, BestRouteResult? native)
    {
        public RecordingInventory Inventory { get; } = new(snapshot);

        public RecordingQuery Query { get; } = new(native);

        public StringWriter Stdout { get; } = new();

        public StringWriter Stderr { get; } = new();

        public Task<int> RunAsync(string destination) =>
            new RouteCommand(Inventory, Query, Stdout, Stderr).RunAsync(destination, Ct);
    }

    private sealed class RecordingInventory(NetworkSnapshot snapshot) : INetworkInventory
    {
        public List<CaptureOptions> Requests { get; } = [];

        public Task<NetworkSnapshot> CaptureAsync(CaptureOptions options, CancellationToken ct)
        {
            Requests.Add(options);
            return Task.FromResult(snapshot);
        }
    }

    // A null result stands for the native API rejecting the destination (ArgumentException).
    private sealed class RecordingQuery(BestRouteResult? result) : IBestRouteQuery
    {
        public List<IPAddress> Destinations { get; } = [];

        public BestRouteResult Query(IPAddress destination)
        {
            Destinations.Add(destination);
            return result ?? throw new ArgumentException("rejected", nameof(destination));
        }
    }

    private sealed class FakePolicy(PolicyValidationResult result) : IPolicyProvider
    {
        public Task<PolicyValidationResult> LoadAsync(CancellationToken ct) => Task.FromResult(result);
    }

    private sealed class FakeProbeRunner : IProbeRunner
    {
        public List<ProbeRequest> Requests { get; } = [];

        public Dictionary<string, ProbeOutcome> Outcomes { get; } = [];

        public Task<ProbeResult> RunAsync(ProbeRequest request, CancellationToken ct)
        {
            Requests.Add(request);
            var outcome = Outcomes.GetValueOrDefault(request.Target.Id, ProbeOutcome.ProbeOk);
            return Task.FromResult(new ProbeResult(request.Target.Id, ExecutionContextKind.User, outcome, null, null, TimeSpan.FromMilliseconds(12), Captured));
        }
    }
}
