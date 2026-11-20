using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Security.Principal;
using System.Text;
using Ntm.Core.Execution;
using Ntm.Core.Net;
using Ntm.Windows.IntegrationTests.TestSupport;
using Ntm.Windows.Journal;
using Ntm.Windows.Security;

namespace Ntm.Windows.IntegrationTests.Qa;

// QA cycle 2: durability and corruption edge cases of the JSONL route journal (SPEC 7.4 journal before write, T10, T22).
// Invariant: corruption is always an explicit result (issue or exception); an ownership record is never silently lost.
public sealed class JournalEdgeTests
{
    private static readonly DateTimeOffset Utc = new(2026, 11, 19, 12, 0, 0, TimeSpan.Zero);
    private static readonly Guid BatchId = Guid.Parse("11111111-2222-3333-4444-555555555555");
    private static readonly Guid InterfaceId = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");

    private static JournalRecord Rec(long seq, JournalRecordKind kind = JournalRecordKind.AddIntent, Guid? op = null,
        RouteWriteStatus? status = null) => new(
        seq, kind, Utc, BatchId, op ?? Guid.NewGuid(), "policy-1", 7, 3, "ex-1", InterfaceId, 1234,
        Cidr.Parse("10.20.0.0/16"), IPAddress.Parse("192.168.1.1"), 25,
        kind == JournalRecordKind.AddIntent ? PriorRouteState.Absent : null, status, 0, null, null);

    private static JournalRecord[] Owned(long firstSeq, Guid op) =>
    [
        Rec(firstSeq, JournalRecordKind.AddIntent, op),
        Rec(firstSeq + 1, JournalRecordKind.AddResult, op, RouteWriteStatus.Ok),
    ];

    private static string? Secure(string directory) => null;

    private static string Line(JournalRecord r) => JournalCodec.Encode(r) + "\n";

    private static string JournalPath(TempDirectory dir) => dir.Combine("journal.jsonl");

    private static JsonlRouteJournal Open(TempDirectory dir, Func<string, string?>? verify = null)
        => new(JournalPath(dir), verify ?? Secure);

    private static Task WriteTextAsync(TempDirectory dir, string text)
        => File.WriteAllTextAsync(JournalPath(dir), text, TestContext.Current.CancellationToken);

    private static Task<JournalReadResult> ReadAsync(JsonlRouteJournal journal)
        => journal.ReadAllAsync(TestContext.Current.CancellationToken);

    // A healthy read must return every record that is in the file; otherwise the issue must be explicit.
    private static void AssertNoSilentLoss(JournalReadResult read, int expectedRecords)
    {
        if (read.Issue is JournalIssue.None or JournalIssue.TornTail)
        {
            Assert.Equal(expectedRecords, read.Records.Count);
        }
        else
        {
            Assert.Equal(JournalIssue.CorruptLine, read.Issue);
        }
    }

    // Valid JSONL of exactly targetBytes bytes (ASCII, LF), every line within the writer's line cap.
    private static string FillWithValidLines(long targetBytes, out int lineCount)
    {
        const int Nominal = 8000;
        var sb = new StringBuilder();
        long written = 0;
        long seq = 0;
        lineCount = 0;
        while (written < targetBytes)
        {
            seq++;
            var remaining = targetBytes - written;
            var size = remaining < 2 * Nominal ? remaining : Nominal;
            var bare = JournalCodec.Encode(Rec(seq) with { PolicyId = string.Empty }).Length + 1;
            var line = JournalCodec.Encode(Rec(seq) with { PolicyId = new string('a', (int)size - bare) }) + "\n";
            Assert.Equal(size, line.Length);
            sb.Append(line);
            written += line.Length;
            lineCount++;
        }

        Assert.Equal(targetBytes, written);
        return sb.ToString();
    }

    [Fact]
    public async Task ReadAllAsync_EmptyFile_IsHealthyAndEmpty()
    {
        using var dir = new TempDirectory();
        await File.WriteAllBytesAsync(JournalPath(dir), [], TestContext.Current.CancellationToken);

        var read = await ReadAsync(Open(dir));

        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.Empty(read.Records);
    }

    [Fact]
    public async Task ReadAllAsync_MissingFile_DoesNotCreateTheFile()
    {
        using var dir = new TempDirectory();

        await ReadAsync(Open(dir));

        Assert.False(File.Exists(JournalPath(dir)));
    }

    [Fact]
    public async Task ReadAllAsync_OnlyBlankLines_NeverReportsRecords()
    {
        using var dir = new TempDirectory();
        await WriteTextAsync(dir, "\n\n");

        var read = await ReadAsync(Open(dir));

        Assert.Empty(read.Records);
    }

    [Fact]
    public async Task ReadAllAsync_BlankLineBetweenRecords_IsNotSilentlyHealthyWithMissingRecords()
    {
        using var dir = new TempDirectory();
        await WriteTextAsync(dir, Line(Rec(1)) + "\n" + Line(Rec(2)));

        var read = await ReadAsync(Open(dir));

        AssertNoSilentLoss(read, 2);
    }

    [Fact]
    public async Task ReadAllAsync_Utf8BomAtStart_IsNotSilentlyHealthyWithMissingRecords()
    {
        using var dir = new TempDirectory();
        var body = Encoding.UTF8.GetBytes(Line(Rec(1)) + Line(Rec(2)) + Line(Rec(3)));
        await File.WriteAllBytesAsync(JournalPath(dir), [0xEF, 0xBB, 0xBF, .. body], TestContext.Current.CancellationToken);

        var read = await ReadAsync(Open(dir));

        AssertNoSilentLoss(read, 3);
    }

    [Fact]
    public async Task ReadAllAsync_CrLfLineEndings_ReadsEveryRecord()
    {
        using var dir = new TempDirectory();
        await WriteTextAsync(dir, string.Concat(new[] { Rec(1), Rec(2), Rec(3) }.Select(r => JournalCodec.Encode(r) + "\r\n")));

        var read = await ReadAsync(Open(dir));

        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.Equal([1L, 2L, 3L], read.Records.Select(r => r.Seq));
    }

    [Fact]
    public async Task ReadAllAsync_MixedLfAndCrLf_ReadsEveryRecord()
    {
        using var dir = new TempDirectory();
        await WriteTextAsync(dir, JournalCodec.Encode(Rec(1)) + "\r\n" + Line(Rec(2)) + JournalCodec.Encode(Rec(3)) + "\r\n");

        var read = await ReadAsync(Open(dir));

        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.Equal([1L, 2L, 3L], read.Records.Select(r => r.Seq));
    }

    [Fact]
    public async Task ReadAllAsync_LoneCarriageReturnSeparator_IsNotSilentlyHealthyWithMissingRecords()
    {
        using var dir = new TempDirectory();
        await WriteTextAsync(dir, JournalCodec.Encode(Rec(1)) + "\r" + Line(Rec(2)));

        var read = await ReadAsync(Open(dir));

        AssertNoSilentLoss(read, 2);
    }

    [Fact]
    public async Task ReadAllAsync_TwoRecordsOnOneLine_IsCorruptNotHealthy()
    {
        using var dir = new TempDirectory();
        await WriteTextAsync(dir, Line(Rec(1)) + JournalCodec.Encode(Rec(2)) + JournalCodec.Encode(Rec(3)) + "\n" + Line(Rec(4)));

        var read = await ReadAsync(Open(dir));

        Assert.Equal(JournalIssue.CorruptLine, read.Issue);
        Assert.Equal([1L], read.Records.Select(r => r.Seq));
    }

    [Fact]
    public async Task ReadAllAsync_InvalidUtf8InsideAString_IsCorruptNotSilentlyRewritten()
    {
        using var dir = new TempDirectory();
        var good = Encoding.UTF8.GetBytes(JournalCodec.Encode(Rec(1) with { PolicyId = "pol-x" }) + "\n");
        var marker = Encoding.UTF8.GetBytes("pol-x");
        var at = good.AsSpan().IndexOf(marker);
        Assert.True(at > 0);
        byte[] bad = [.. good[..(at + 3)], 0xFF, .. good[(at + 3)..]];
        await File.WriteAllBytesAsync(JournalPath(dir), bad, TestContext.Current.CancellationToken);

        var read = await ReadAsync(Open(dir));

        Assert.Equal(JournalIssue.CorruptLine, read.Issue);
        Assert.Empty(read.Records);
    }

    [Fact]
    public async Task ReadAllAsync_BinaryGarbageWithNulBytes_IsCorruptLine()
    {
        using var dir = new TempDirectory();
        byte[] garbage = [0, 0, 0, 0, 0xFF, 0xFE, 0, (byte)'\n', 0, 0, (byte)'\n'];
        await File.WriteAllBytesAsync(JournalPath(dir), garbage, TestContext.Current.CancellationToken);

        var read = await ReadAsync(Open(dir));

        Assert.Equal(JournalIssue.CorruptLine, read.Issue);
        Assert.Empty(read.Records);
    }

    [Theory]
    [InlineData("\"kind\":\"AddIntent\"", "\"kind\":\"TeleportIntent\"")]
    [InlineData("\"kind\":\"AddIntent\"", "\"kind\":99")]
    [InlineData("\"kind\":\"AddIntent\"", "\"kind\":null")]
    [InlineData("\"kind\":\"AddIntent\"", "\"kind\":\"\"")]
    [InlineData("\"seq\":2,", "\"seq\":2,\"surprise\":true,")]
    [InlineData("\"seq\":2,", "")]
    public async Task ReadAllAsync_UnknownOrMalformedMiddleRecord_IsCorruptLineAndLedgerIsUnhealthy(string find, string replace)
    {
        using var dir = new TempDirectory();
        var middle = JournalCodec.Encode(Rec(2));
        Assert.Contains(find, middle, StringComparison.Ordinal);
        await WriteTextAsync(dir, Line(Rec(1)) + middle.Replace(find, replace, StringComparison.Ordinal) + "\n" + Line(Rec(3)));

        var read = await ReadAsync(Open(dir));

        Assert.Equal(JournalIssue.CorruptLine, read.Issue);
        Assert.Equal([1L], read.Records.Select(r => r.Seq));
        Assert.False(OwnershipLedger.Replay(read).Healthy);
    }

    [Fact]
    public async Task ReadAllAsync_CorruptLineAfterOwnedRoute_KeepsOwnershipAndMarksLedgerUnhealthy()
    {
        using var dir = new TempDirectory();
        var op = Guid.NewGuid();
        var release = Rec(4, JournalRecordKind.DeleteIntent, op);
        var releaseResult = Rec(5, JournalRecordKind.DeleteResult, op, RouteWriteStatus.Ok);
        await WriteTextAsync(dir, string.Concat(Owned(1, op).Select(Line)) + "{{{ corrupt\n" + Line(release) + Line(releaseResult));

        var read = await ReadAsync(Open(dir));
        var ledger = OwnershipLedger.Replay(read);

        Assert.Equal(JournalIssue.CorruptLine, read.Issue);
        Assert.False(ledger.Healthy);
        Assert.Single(ledger.Owned);
        Assert.Equal(op, ledger.Owned[0].OperationId);
    }

    [Fact]
    public async Task ReadAllAsync_TornTailAfterOwnedRoute_KeepsOwnershipAndLedgerStaysHealthy()
    {
        using var dir = new TempDirectory();
        var op = Guid.NewGuid();
        var partial = JournalCodec.Encode(Rec(3, JournalRecordKind.BatchCommitted));
        await WriteTextAsync(dir, string.Concat(Owned(1, op).Select(Line)) + partial[..(partial.Length - 5)]);

        var read = await ReadAsync(Open(dir));
        var ledger = OwnershipLedger.Replay(read);

        Assert.Equal(JournalIssue.TornTail, read.Issue);
        Assert.True(ledger.Healthy);
        var route = Assert.Single(ledger.Owned);
        Assert.False(route.BatchCommitted);
    }

    [Fact]
    public async Task ReadAllAsync_OutOfOrderSequence_IsReadButLedgerIsUnhealthy()
    {
        using var dir = new TempDirectory();
        await WriteTextAsync(dir, Line(Rec(1)) + Line(Rec(3)) + Line(Rec(2)));

        var read = await ReadAsync(Open(dir));

        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.Equal(3, read.Records.Count);
        Assert.False(OwnershipLedger.Replay(read).Healthy);
    }

    [Fact]
    public async Task ReadAllAsync_DuplicateSequence_LedgerIsUnhealthy()
    {
        using var dir = new TempDirectory();
        await WriteTextAsync(dir, Line(Rec(1)) + Line(Rec(1)));

        var read = await ReadAsync(Open(dir));

        Assert.False(OwnershipLedger.Replay(read).Healthy);
    }

    [Fact]
    public async Task ReadAllAsync_ResultWithoutIntent_LedgerIsUnhealthy()
    {
        using var dir = new TempDirectory();
        await WriteTextAsync(dir, Line(Rec(1, JournalRecordKind.AddResult, status: RouteWriteStatus.Ok)));

        var read = await ReadAsync(Open(dir));

        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.False(OwnershipLedger.Replay(read).Healthy);
    }

    [Fact]
    public async Task ReadAllAsync_JournalWhoseFirstSequenceIsNotOne_LedgerIsUnhealthy()
    {
        // The head of the file (records 1..4) is gone: whatever those records owned would be silently forgotten.
        using var dir = new TempDirectory();
        await WriteTextAsync(dir, Line(Rec(5, JournalRecordKind.BatchCommitted)));

        var read = await ReadAsync(Open(dir));

        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.False(OwnershipLedger.Replay(read).Healthy);
    }

    [Fact]
    public async Task AppendAsync_AfterPartialTail_NewRecordIsReadableAndNotMergedIntoTheTornBytes()
    {
        using var dir = new TempDirectory();
        var journal = Open(dir);
        await journal.AppendAsync(Rec(1), TestContext.Current.CancellationToken);
        await journal.AppendAsync(Rec(2), TestContext.Current.CancellationToken);
        var partial = JournalCodec.Encode(Rec(3));
        await File.AppendAllTextAsync(JournalPath(dir), partial[..(partial.Length / 2)], TestContext.Current.CancellationToken);

        await journal.AppendAsync(Rec(4), TestContext.Current.CancellationToken);
        var read = await ReadAsync(journal);

        Assert.Contains(4L, read.Records.Select(r => r.Seq));
        Assert.NotEqual(JournalIssue.CorruptLine, read.Issue);
    }

    [Fact]
    public async Task AppendAsync_AfterCompleteRecordMissingItsNewline_NewRecordIsReadableAndNotMerged()
    {
        using var dir = new TempDirectory();
        await WriteTextAsync(dir, Line(Rec(1)) + JournalCodec.Encode(Rec(2)));
        var journal = Open(dir);

        await journal.AppendAsync(Rec(3), TestContext.Current.CancellationToken);
        var read = await ReadAsync(journal);

        Assert.Contains(3L, read.Records.Select(r => r.Seq));
        Assert.NotEqual(JournalIssue.CorruptLine, read.Issue);
    }

    [Fact]
    public async Task AppendAsync_HostileStringsWithLineBreaks_RoundTripAsOneLineEach()
    {
        using var dir = new TempDirectory();
        var journal = Open(dir);
        var hostile = "a\r\nb\nc" + (char)0x2028 + "d" + (char)0x85 + "e\0f\"g\\h";
        var first = Rec(1) with { PolicyId = hostile, ExceptionId = "\n\r" };
        var second = Rec(2) with { PolicyId = hostile, ExceptionId = "\r\n" };

        await journal.AppendAsync(first, TestContext.Current.CancellationToken);
        await journal.AppendAsync(second, TestContext.Current.CancellationToken);
        var read = await ReadAsync(journal);

        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.Equal(2, read.Records.Count);
        Assert.Equal(hostile, read.Records[0].PolicyId);
        Assert.Equal("\r\n", read.Records[1].ExceptionId);
        var bytes = await File.ReadAllBytesAsync(JournalPath(dir), TestContext.Current.CancellationToken);
        Assert.Equal(2, bytes.Count(b => b == (byte)'\n'));
        Assert.DoesNotContain((byte)'\r', bytes);
    }

    [Fact]
    public async Task AppendAsync_LineExactlyAtTheLineCap_IsAccepted()
    {
        using var dir = new TempDirectory();
        var bare = JournalCodec.Encode(Rec(1) with { PolicyId = string.Empty }).Length;
        var record = Rec(1) with { PolicyId = new string('p', JsonlRouteJournal.MaxLineBytes - bare) };
        Assert.Equal(JsonlRouteJournal.MaxLineBytes, JournalCodec.Encode(record).Length);
        var journal = Open(dir);

        await journal.AppendAsync(record, TestContext.Current.CancellationToken);
        var read = await ReadAsync(journal);

        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.Single(read.Records);
    }

    [Fact]
    public async Task AppendAsync_LineOneByteOverTheLineCap_ThrowsAndWritesNothing()
    {
        using var dir = new TempDirectory();
        var bare = JournalCodec.Encode(Rec(1) with { PolicyId = string.Empty }).Length;
        var record = Rec(1) with { PolicyId = new string('p', JsonlRouteJournal.MaxLineBytes - bare + 1) };

        var ex = await Assert.ThrowsAsync<IOException>(() => Open(dir).AppendAsync(record, TestContext.Current.CancellationToken));

        Assert.Contains("JOURNAL_LINE_TOO_LARGE", ex.Message, StringComparison.Ordinal);
        Assert.False(File.Exists(JournalPath(dir)));
    }

    [Fact]
    public async Task AppendAsync_AfterRefusedOversizedLine_NextValidRecordIsStillAppended()
    {
        using var dir = new TempDirectory();
        var journal = Open(dir);
        var huge = Rec(1) with { PolicyId = new string('p', JsonlRouteJournal.MaxLineBytes + 100) };
        await Assert.ThrowsAsync<IOException>(() => journal.AppendAsync(huge, TestContext.Current.CancellationToken));

        await journal.AppendAsync(Rec(1), TestContext.Current.CancellationToken);
        var read = await ReadAsync(journal);

        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.Equal([1L], read.Records.Select(r => r.Seq));
    }

    [Fact]
    public async Task AppendAsync_FillingTheFileToExactlyTheCap_IsAcceptedThenNextAppendIsRefused()
    {
        using var dir = new TempDirectory();
        var last = Rec(100_000);
        var lastLength = JournalCodec.Encode(last).Length + 1;
        var fill = FillWithValidLines(JsonlRouteJournal.MaxFileBytes - lastLength, out var lines);
        await WriteTextAsync(dir, fill);
        var journal = Open(dir);

        await journal.AppendAsync(last, TestContext.Current.CancellationToken);

        Assert.Equal(JsonlRouteJournal.MaxFileBytes, new FileInfo(JournalPath(dir)).Length);
        var read = await ReadAsync(journal);
        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.Equal(lines + 1, read.Records.Count);
        Assert.Equal(100_000L, read.Records[^1].Seq);

        var ex = await Assert.ThrowsAsync<IOException>(() => journal.AppendAsync(Rec(100_001), TestContext.Current.CancellationToken));
        Assert.Contains("JOURNAL_FULL", ex.Message, StringComparison.Ordinal);
        Assert.Equal(JsonlRouteJournal.MaxFileBytes, new FileInfo(JournalPath(dir)).Length);
    }

    [Fact]
    public async Task AppendAsync_OneByteBeyondTheCap_ThrowsJournalFullAndKeepsEveryRecord()
    {
        using var dir = new TempDirectory();
        var last = Rec(100_000);
        var lastLength = JournalCodec.Encode(last).Length + 1;
        var fill = FillWithValidLines(JsonlRouteJournal.MaxFileBytes - lastLength + 1, out var lines);
        await WriteTextAsync(dir, fill);
        var journal = Open(dir);

        var ex = await Assert.ThrowsAsync<IOException>(() => journal.AppendAsync(last, TestContext.Current.CancellationToken));
        var read = await ReadAsync(journal);

        Assert.Contains("JOURNAL_FULL", ex.Message, StringComparison.Ordinal);
        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.Equal(lines, read.Records.Count);
    }

    [Fact]
    public async Task ReadAllAsync_FileExactlyAtTheCap_ReadsEveryRecord()
    {
        using var dir = new TempDirectory();
        await WriteTextAsync(dir, FillWithValidLines(JsonlRouteJournal.MaxFileBytes, out var lines));

        var read = await ReadAsync(Open(dir));

        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.Equal(lines, read.Records.Count);
    }

    [Fact]
    public async Task AppendAsync_TwoInstancesOnTheSameFile_EveryAppendIsEitherDurableOrAnExplicitIoException()
    {
        using var dir = new TempDirectory();
        var a = Open(dir);
        var b = Open(dir);
        var succeeded = new ConcurrentBag<long>();
        var refused = new ConcurrentBag<long>();

        async Task Writer(JsonlRouteJournal journal, long firstSeq)
        {
            await Task.Yield();
            for (var i = 0; i < 40; i++)
            {
                var seq = firstSeq + i;
                try
                {
                    await journal.AppendAsync(Rec(seq), TestContext.Current.CancellationToken);
                    succeeded.Add(seq);
                }
                catch (IOException)
                {
                    refused.Add(seq);
                }
            }
        }

        await Task.WhenAll(Writer(a, 1), Writer(b, 1001));
        var read = await ReadAsync(a);

        Assert.Equal(80, succeeded.Count + refused.Count);
        Assert.NotEmpty(succeeded);
        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.Equal(succeeded.Order(), read.Records.Select(r => r.Seq).Order());
        Assert.Equal(read.Records.Count, read.Records.Select(r => r.Seq).Distinct().Count());
    }

    [Fact]
    public async Task ReadAllAsync_SecondInstance_SeesEveryRecordTheFirstAppended()
    {
        using var dir = new TempDirectory();
        var writer = Open(dir);
        for (long i = 1; i <= 5; i++)
        {
            await writer.AppendAsync(Rec(i), TestContext.Current.CancellationToken);
        }

        var read = await ReadAsync(Open(dir));

        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.Equal([1L, 2L, 3L, 4L, 5L], read.Records.Select(r => r.Seq));
    }

    [Fact]
    public async Task ReadAllAsync_FileHeldExclusivelyByAnotherProcessHandle_IsUnavailableNotEmptyAndHealthy()
    {
        using var dir = new TempDirectory();
        await WriteTextAsync(dir, Line(Rec(1)));
        using var held = new FileStream(JournalPath(dir), FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        var read = await ReadAsync(Open(dir));

        Assert.Equal(JournalIssue.Unavailable, read.Issue);
        Assert.Empty(read.Records);
    }

    [Fact]
    public async Task AppendAsync_FileHeldExclusivelyByAnotherHandle_ThrowsIoException()
    {
        using var dir = new TempDirectory();
        await WriteTextAsync(dir, Line(Rec(1)));
        using var held = new FileStream(JournalPath(dir), FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        await Assert.ThrowsAsync<IOException>(() => Open(dir).AppendAsync(Rec(2), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task ReadAllAsync_JournalPathIsADirectory_IsNotReportedAsHealthyEmpty()
    {
        using var dir = new TempDirectory();
        Directory.CreateDirectory(JournalPath(dir));

        var read = await ReadAsync(Open(dir));

        Assert.NotEqual(JournalIssue.None, read.Issue);
    }

    [Fact]
    public async Task AppendAsync_JournalPathIsADirectory_Throws()
    {
        using var dir = new TempDirectory();
        Directory.CreateDirectory(JournalPath(dir));

        await Assert.ThrowsAnyAsync<Exception>(() => Open(dir).AppendAsync(Rec(1), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AppendAsync_PreCancelledToken_ThrowsCancellationAndWritesNothing()
    {
        using var dir = new TempDirectory();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Open(dir).AppendAsync(Rec(1), new CancellationToken(true)));

        Assert.False(File.Exists(JournalPath(dir)));
    }

    [Fact]
    public async Task ReadAllAsync_PreCancelledToken_ThrowsCancellation()
    {
        using var dir = new TempDirectory();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Open(dir).ReadAllAsync(new CancellationToken(true)));
    }

    [Fact]
    public void AppendAsync_NullRecord_ThrowsArgumentNull()
    {
        using var dir = new TempDirectory();
        var journal = Open(dir);

        Assert.Throws<ArgumentNullException>(() =>
        {
            _ = journal.AppendAsync(null!, TestContext.Current.CancellationToken);
        });
    }

    [Fact]
    public void Constructor_PathWithoutDirectory_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() =>
        {
            _ = new JsonlRouteJournal(Path.GetPathRoot(Path.GetTempPath())!, Secure);
        });
    }

    [Fact]
    public async Task AppendAsync_DirectoryBecomesInsecureAfterFirstAppend_SecondAppendIsRefusedAndReadReportsInsecure()
    {
        using var dir = new TempDirectory();
        var insecure = false;
        var journal = Open(dir, _ => insecure ? "everyone-can-write" : null);
        await journal.AppendAsync(Rec(1), TestContext.Current.CancellationToken);

        insecure = true;
        var ex = await Assert.ThrowsAsync<IOException>(() => journal.AppendAsync(Rec(2), TestContext.Current.CancellationToken));
        var read = await ReadAsync(journal);

        Assert.Contains("JOURNAL_INSECURE", ex.Message, StringComparison.Ordinal);
        Assert.Contains("everyone-can-write", ex.Message, StringComparison.Ordinal);
        Assert.Equal(JournalIssue.Insecure, read.Issue);
        Assert.Empty(read.Records);
        var onDisk = await File.ReadAllTextAsync(JournalPath(dir), TestContext.Current.CancellationToken);
        Assert.Single(onDisk.Split('\n', StringSplitOptions.RemoveEmptyEntries));
    }

    [Fact]
    public async Task ReadAllAsync_InsecureDirectoryWithoutJournalFile_ReportsInsecureNotHealthyEmpty()
    {
        using var dir = new TempDirectory();

        var read = await ReadAsync(Open(dir, _ => "untrusted-owner"));

        Assert.Equal(JournalIssue.Insecure, read.Issue);
    }

    [Fact]
    public async Task ReadAllAsync_VerifierThrows_ExceptionPropagatesInsteadOfAHealthyResult()
    {
        using var dir = new TempDirectory();
        await WriteTextAsync(dir, Line(Rec(1)));
        var journal = Open(dir, _ => throw new InvalidOperationException("acl probe failed"));

        await Assert.ThrowsAsync<InvalidOperationException>(() => journal.ReadAllAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AppendAsync_VerifierThrows_ExceptionPropagatesAndNothingIsWritten()
    {
        using var dir = new TempDirectory();
        var journal = Open(dir, _ => throw new InvalidOperationException("acl probe failed"));

        await Assert.ThrowsAsync<InvalidOperationException>(() => journal.AppendAsync(Rec(1), TestContext.Current.CancellationToken));

        Assert.False(File.Exists(JournalPath(dir)));
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task AppendAsync_RealVerifierWithNoTrustedWriters_IsRefusedAsInsecureAndReadReportsInsecure()
    {
        using var dir = new TempDirectory();
        var journal = Open(dir, d => SecureDirectory.Verify(d, new HashSet<SecurityIdentifier>()));

        var ex = await Assert.ThrowsAsync<IOException>(() => journal.AppendAsync(Rec(1), TestContext.Current.CancellationToken));
        var read = await ReadAsync(journal);

        Assert.Contains("JOURNAL_INSECURE", ex.Message, StringComparison.Ordinal);
        Assert.False(File.Exists(JournalPath(dir)));
        Assert.Equal(JournalIssue.Insecure, read.Issue);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task AppendAsync_JournalDirectoryIsAJunction_IsRefusedAsReparsePointAndTargetStaysEmpty()
    {
        using var dir = new TempDirectory();
        var target = Directory.CreateDirectory(dir.Combine("target")).FullName;
        var link = dir.Combine("link");
        try
        {
            using (var mklink = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"")
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
            }))
            {
                Assert.NotNull(mklink);
                await mklink.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
                await mklink.WaitForExitAsync(TestContext.Current.CancellationToken);
            }

            Assert.True(Directory.Exists(link));
            var journal = new JsonlRouteJournal(Path.Combine(link, "journal.jsonl"),
                d => SecureDirectory.Verify(d, AclInspector.StateWriters));

            var ex = await Assert.ThrowsAsync<IOException>(() => journal.AppendAsync(Rec(1), TestContext.Current.CancellationToken));
            var read = await ReadAsync(journal);

            Assert.Contains("reparse", ex.Message, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(JournalIssue.Insecure, read.Issue);
            Assert.False(File.Exists(Path.Combine(target, "journal.jsonl")));
        }
        finally
        {
            if (Directory.Exists(link))
            {
                Directory.Delete(link); // removes the junction only
            }
        }
    }
}
