using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Ntm.Core.Execution;
using Ntm.Core.Net;
using Ntm.Windows.IntegrationTests.TestSupport;
using Ntm.Windows.Journal;
using Ntm.Windows.Security;

namespace Ntm.Windows.IntegrationTests.Journal;

public sealed class JsonlRouteJournalTests
{
    private static readonly DateTimeOffset Utc = new(2026, 11, 19, 12, 0, 0, TimeSpan.Zero);

    private static JournalRecord Record(long seq) => new(
        seq, JournalRecordKind.AddIntent, Utc, Guid.NewGuid(), Guid.NewGuid(), "policy-1", 7, 3, "ex-1",
        Guid.NewGuid(), 1234, Cidr.Parse("10.20.0.0/16"), IPAddress.Parse("192.168.1.1"), 25,
        PriorRouteState.Absent, null, 0, null, null);

    private const long HardCap = JsonlRouteJournal.MaxFileBytes + JsonlRouteJournal.RollbackHeadroomBytes;

    private static JournalRecord Of(long seq, JournalRecordKind kind) => Record(seq) with { Kind = kind, PriorState = null };

    private static string? Secure(string directory) => null;

    private static JsonlRouteJournal Open(TempDirectory dir, Func<string, string?>? verify = null,
        Func<FileSystemSecurity, string?>? verifyFile = null)
        => new(dir.Combine("journal.jsonl"), verify ?? Secure, verifyFile);

    // Newline-terminated filler of exactly the given size (one long line of 'x').
    private static byte[] Filler(long length)
    {
        var bytes = new byte[(int)length];
        Array.Fill(bytes, (byte)'x');
        bytes[^1] = (byte)'\n';
        return bytes;
    }

    private static string LineOf(JournalRecord r) => JournalCodec.Encode(r) + "\n";

    [Fact]
    public async Task AppendAsync_ThreeRecords_ReadAllReturnsThemInOrder()
    {
        using var dir = new TempDirectory();
        var journal = Open(dir);
        var sent = new[] { Record(1), Record(2), Record(3) };

        foreach (var r in sent)
        {
            await journal.AppendAsync(r, TestContext.Current.CancellationToken);
        }

        var read = await journal.ReadAllAsync(TestContext.Current.CancellationToken);

        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.Equal([1L, 2L, 3L], read.Records.Select(r => r.Seq));
        Assert.Equal(sent.Select(r => r.OperationId), read.Records.Select(r => r.OperationId));
    }

    [Fact]
    public async Task ReadAllAsync_MissingFile_IsEmptyAndHealthy()
    {
        using var dir = new TempDirectory();

        var read = await Open(dir).ReadAllAsync(TestContext.Current.CancellationToken);

        Assert.Empty(read.Records);
        Assert.Equal(JournalIssue.None, read.Issue);
    }

    [Fact]
    public async Task ReadAllAsync_MissingDirectory_IsUnavailableAndNothingIsCreated()
    {
        using var dir = new TempDirectory();
        var missing = dir.Combine("nope");
        var journal = new JsonlRouteJournal(Path.Combine(missing, "journal.jsonl"), Secure);

        var read = await journal.ReadAllAsync(TestContext.Current.CancellationToken);

        Assert.Equal(JournalIssue.Unavailable, read.Issue);
        Assert.Empty(read.Records);
        Assert.False(Directory.Exists(missing));
    }

    [Fact]
    public async Task AppendAsync_MissingDirectory_ThrowsAndDoesNotCreateIt()
    {
        using var dir = new TempDirectory();
        var missing = dir.Combine("nope");
        var journal = new JsonlRouteJournal(Path.Combine(missing, "journal.jsonl"), Secure);

        await Assert.ThrowsAsync<DirectoryNotFoundException>(
            () => journal.AppendAsync(Record(1), TestContext.Current.CancellationToken));

        Assert.False(Directory.Exists(missing));
    }

    [Fact]
    public async Task ReadAllAsync_PartialTailLine_ReportsTornTailKeepingEarlierRecords()
    {
        using var dir = new TempDirectory();
        var journal = Open(dir);
        for (long i = 1; i <= 3; i++)
        {
            await journal.AppendAsync(Record(i), TestContext.Current.CancellationToken);
        }

        var partial = JournalCodec.Encode(Record(4));
        await File.AppendAllTextAsync(dir.Combine("journal.jsonl"), partial[..(partial.Length / 2)], TestContext.Current.CancellationToken);

        var read = await journal.ReadAllAsync(TestContext.Current.CancellationToken);

        Assert.Equal(JournalIssue.TornTail, read.Issue);
        Assert.Equal([1L, 2L, 3L], read.Records.Select(r => r.Seq));
    }

    [Fact]
    public async Task ReadAllAsync_GarbageMiddleLine_ReportsCorruptLineKeepingRecordsBefore()
    {
        using var dir = new TempDirectory();
        var text = LineOf(Record(1)) + "this is not json\n" + LineOf(Record(3));
        await File.WriteAllTextAsync(dir.Combine("journal.jsonl"), text, TestContext.Current.CancellationToken);

        var read = await Open(dir).ReadAllAsync(TestContext.Current.CancellationToken);

        Assert.Equal(JournalIssue.CorruptLine, read.Issue);
        var only = Assert.Single(read.Records);
        Assert.Equal(1, only.Seq);
    }

    [Fact]
    public async Task ReadAllAsync_CorruptLineBeforeTornTail_ReportsCorruptLine()
    {
        using var dir = new TempDirectory();
        var text = "garbage\n" + JournalCodec.Encode(Record(2));
        await File.WriteAllTextAsync(dir.Combine("journal.jsonl"), text, TestContext.Current.CancellationToken);

        var read = await Open(dir).ReadAllAsync(TestContext.Current.CancellationToken);

        Assert.Equal(JournalIssue.CorruptLine, read.Issue);
        Assert.Empty(read.Records);
    }

    [Fact]
    public async Task AppendAsync_SecondWriterHoldsFile_Throws()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("journal.jsonl");
        await File.WriteAllTextAsync(path, string.Empty, TestContext.Current.CancellationToken);
        using var other = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read);

        await Assert.ThrowsAsync<IOException>(
            () => Open(dir).AppendAsync(Record(1), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AppendAsync_InsecureDirectory_ThrowsJournalInsecureAndWritesNothing()
    {
        using var dir = new TempDirectory();
        var journal = Open(dir, _ => "world-writable");

        var ex = await Assert.ThrowsAsync<IOException>(
            () => journal.AppendAsync(Record(1), TestContext.Current.CancellationToken));

        Assert.Contains("JOURNAL_INSECURE", ex.Message, StringComparison.Ordinal);
        Assert.False(File.Exists(dir.Combine("journal.jsonl")));
    }

    [Fact]
    public async Task ReadAllAsync_InsecureDirectory_ReportsInsecure()
    {
        using var dir = new TempDirectory();
        await File.WriteAllTextAsync(dir.Combine("journal.jsonl"), LineOf(Record(1)), TestContext.Current.CancellationToken);

        var read = await Open(dir, _ => "world-writable").ReadAllAsync(TestContext.Current.CancellationToken);

        Assert.Equal(JournalIssue.Insecure, read.Issue);
        Assert.Empty(read.Records);
    }

    [Fact]
    public async Task AppendAsync_VerifierReceivesJournalDirectory()
    {
        using var dir = new TempDirectory();
        string? seen = null;
        var journal = Open(dir, d =>
        {
            seen = d;
            return null;
        });

        await journal.AppendAsync(Record(1), TestContext.Current.CancellationToken);

        Assert.Equal(Path.GetFullPath(dir.FullPath), seen);
    }

    [Fact]
    public async Task AppendAsync_FileAtCap_ThrowsJournalFullAndKeepsFile()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("journal.jsonl");
        var filler = new byte[(int)JsonlRouteJournal.MaxFileBytes - 10];
        Array.Fill(filler, (byte)'x');
        await File.WriteAllBytesAsync(path, filler, TestContext.Current.CancellationToken);

        var ex = await Assert.ThrowsAsync<IOException>(
            () => Open(dir).AppendAsync(Record(1), TestContext.Current.CancellationToken));

        Assert.Contains("JOURNAL_FULL", ex.Message, StringComparison.Ordinal);
        Assert.Equal(filler.Length, new FileInfo(path).Length);
    }

    [Fact]
    public async Task ReadAllAsync_FileOverCapPlusHeadroom_IsUnavailable()
    {
        using var dir = new TempDirectory();
        var filler = new byte[(int)HardCap + 1];
        await File.WriteAllBytesAsync(dir.Combine("journal.jsonl"), filler, TestContext.Current.CancellationToken);

        var read = await Open(dir).ReadAllAsync(TestContext.Current.CancellationToken);

        Assert.Equal(JournalIssue.Unavailable, read.Issue);
        Assert.Empty(read.Records);
    }

    [Fact]
    public async Task AppendAsync_ConcurrentAppends_NeverInterleaveLines()
    {
        using var dir = new TempDirectory();
        var journal = Open(dir);

        await Task.WhenAll(Enumerable.Range(1, 20).Select(i => journal.AppendAsync(Record(i), TestContext.Current.CancellationToken)));
        var read = await journal.ReadAllAsync(TestContext.Current.CancellationToken);

        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.Equal(Enumerable.Range(1, 20).Select(i => (long)i), read.Records.Select(r => r.Seq).Order());
    }

    [Fact]
    public async Task AppendAsync_AfterTornTail_DropsOnlyTheFragmentAndKeepsEveryTerminatedRecord()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("journal.jsonl");
        var terminated = LineOf(Record(1)) + LineOf(Record(2));
        await File.WriteAllTextAsync(path, terminated + "{\"seq\":", TestContext.Current.CancellationToken);
        var third = Record(3);
        var journal = Open(dir);

        await journal.AppendAsync(third, TestContext.Current.CancellationToken);

        Assert.Equal(terminated + LineOf(third), await File.ReadAllTextAsync(path, Encoding.UTF8, TestContext.Current.CancellationToken));
        var read = await journal.ReadAllAsync(TestContext.Current.CancellationToken);
        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.Equal([1L, 2L, 3L], read.Records.Select(r => r.Seq));
    }

    [Fact]
    public async Task AppendAsync_AfterNewlinelessCompleteRecord_ReplacesItSoTheSequenceStaysContiguous()
    {
        // ReadAll ignores a newline-less tail, so the executor numbers the next record right after record 1.
        using var dir = new TempDirectory();
        await File.WriteAllTextAsync(dir.Combine("journal.jsonl"), LineOf(Record(1)) + JournalCodec.Encode(Record(2)), TestContext.Current.CancellationToken);
        var journal = Open(dir);
        Assert.Equal(JournalIssue.TornTail, (await journal.ReadAllAsync(TestContext.Current.CancellationToken)).Issue);

        await journal.AppendAsync(Record(2), TestContext.Current.CancellationToken);

        var read = await journal.ReadAllAsync(TestContext.Current.CancellationToken);
        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.Equal([1L, 2L], read.Records.Select(r => r.Seq));
    }

    [Fact]
    public async Task AppendAsync_FirstAppendWasTorn_DropsTheWholeFragment()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("journal.jsonl");
        await File.WriteAllTextAsync(path, "{\"seq\":", TestContext.Current.CancellationToken);
        var first = Record(1);

        await Open(dir).AppendAsync(first, TestContext.Current.CancellationToken);

        Assert.Equal(LineOf(first), await File.ReadAllTextAsync(path, Encoding.UTF8, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AppendAsync_TornFragmentAsLongAsTheLineCap_IsDropped()
    {
        using var dir = new TempDirectory();
        await File.WriteAllTextAsync(
            dir.Combine("journal.jsonl"),
            LineOf(Record(1)) + new string('x', JsonlRouteJournal.MaxLineBytes),
            TestContext.Current.CancellationToken);
        var journal = Open(dir);

        await journal.AppendAsync(Record(2), TestContext.Current.CancellationToken);

        var read = await journal.ReadAllAsync(TestContext.Current.CancellationToken);
        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.Equal([1L, 2L], read.Records.Select(r => r.Seq));
    }

    [Fact]
    public async Task AppendAsync_NewlinelessTailLongerThanAnyRecord_IsNotOurWriteSoItIsKeptAndRefused()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("journal.jsonl");
        var original = LineOf(Record(1)) + new string('x', JsonlRouteJournal.MaxLineBytes + 1);
        await File.WriteAllTextAsync(path, original, TestContext.Current.CancellationToken);

        var ex = await Assert.ThrowsAsync<IOException>(
            () => Open(dir).AppendAsync(Record(2), TestContext.Current.CancellationToken));

        Assert.Contains("JOURNAL_CORRUPT_TAIL", ex.Message, StringComparison.Ordinal);
        Assert.Equal(original, await File.ReadAllTextAsync(path, Encoding.UTF8, TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData(JournalRecordKind.AddIntent)]
    [InlineData(JournalRecordKind.BatchStarted)]
    public async Task AppendAsync_AtTheBaseCap_RefusesRecordsThatStartNewAdds(JournalRecordKind kind)
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("journal.jsonl");
        await File.WriteAllBytesAsync(path, Filler(JsonlRouteJournal.MaxFileBytes), TestContext.Current.CancellationToken);

        var ex = await Assert.ThrowsAsync<IOException>(
            () => Open(dir).AppendAsync(Of(1, kind), TestContext.Current.CancellationToken));

        Assert.Contains("JOURNAL_FULL", ex.Message, StringComparison.Ordinal);
        Assert.Equal(JsonlRouteJournal.MaxFileBytes, new FileInfo(path).Length);
    }

    [Theory]
    [InlineData(JournalRecordKind.DeleteIntent)]
    [InlineData(JournalRecordKind.DeleteResult)]
    [InlineData(JournalRecordKind.AddResult)]
    [InlineData(JournalRecordKind.BatchCommitted)]
    [InlineData(JournalRecordKind.BatchRolledBack)]
    [InlineData(JournalRecordKind.OwnershipReleased)]
    [InlineData(JournalRecordKind.ConflictLatched)]
    [InlineData(JournalRecordKind.LatchCleared)]
    public async Task AppendAsync_AtTheBaseCap_StillAcceptsRecordsThatFinishOrRemoveOwnedRoutes(JournalRecordKind kind)
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("journal.jsonl");
        await File.WriteAllBytesAsync(path, Filler(JsonlRouteJournal.MaxFileBytes), TestContext.Current.CancellationToken);
        var record = Of(1, kind);

        await Open(dir).AppendAsync(record, TestContext.Current.CancellationToken);

        Assert.Equal(JsonlRouteJournal.MaxFileBytes + LineOf(record).Length, new FileInfo(path).Length);
    }

    [Fact]
    public async Task AppendAsync_PastTheHeadroom_RefusesEvenDeleteIntent()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("journal.jsonl");
        await File.WriteAllBytesAsync(path, Filler(HardCap - 10), TestContext.Current.CancellationToken);

        var ex = await Assert.ThrowsAsync<IOException>(
            () => Open(dir).AppendAsync(Of(1, JournalRecordKind.DeleteIntent), TestContext.Current.CancellationToken));

        Assert.Contains("JOURNAL_FULL", ex.Message, StringComparison.Ordinal);
        Assert.Equal(HardCap - 10, new FileInfo(path).Length);
    }

    [Fact]
    public async Task ReadAllAsync_FileInsideTheHeadroom_ReadsEveryRecord()
    {
        using var dir = new TempDirectory();
        var text = new StringBuilder();
        var count = 0;
        while (text.Length <= JsonlRouteJournal.MaxFileBytes)
        {
            text.Append(LineOf(Record(++count) with { PolicyId = new string('a', 8000) }));
        }

        await File.WriteAllTextAsync(dir.Combine("journal.jsonl"), text.ToString(), TestContext.Current.CancellationToken);

        var read = await Open(dir).ReadAllAsync(TestContext.Current.CancellationToken);

        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.Equal(count, read.Records.Count);
    }

    [Fact]
    public async Task AppendAsync_FileAclViolation_ThrowsJournalInsecureAndKeepsFile()
    {
        using var dir = new TempDirectory();
        var path = dir.Combine("journal.jsonl");
        var original = LineOf(Record(1));
        await File.WriteAllTextAsync(path, original, TestContext.Current.CancellationToken);

        var ex = await Assert.ThrowsAsync<IOException>(
            () => Open(dir, verifyFile: _ => "users can write").AppendAsync(Record(2), TestContext.Current.CancellationToken));

        Assert.Contains("JOURNAL_INSECURE", ex.Message, StringComparison.Ordinal);
        Assert.Contains("users can write", ex.Message, StringComparison.Ordinal);
        Assert.Equal(original, await File.ReadAllTextAsync(path, Encoding.UTF8, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task ReadAllAsync_FileAclViolation_ReportsInsecureWithoutRecords()
    {
        using var dir = new TempDirectory();
        await File.WriteAllTextAsync(dir.Combine("journal.jsonl"), LineOf(Record(1)), TestContext.Current.CancellationToken);

        var read = await Open(dir, verifyFile: _ => "users can write").ReadAllAsync(TestContext.Current.CancellationToken);

        Assert.Equal(JournalIssue.Insecure, read.Issue);
        Assert.Empty(read.Records);
    }

    [Fact]
    public async Task FileVerifier_ReceivesTheSecurityOfTheJournalFileOnAppendAndRead()
    {
        using var dir = new TempDirectory();
        var calls = 0;
        var journal = Open(dir, verifyFile: security =>
        {
            Assert.NotNull(security);
            calls++;
            return null;
        });

        await journal.AppendAsync(Record(1), TestContext.Current.CancellationToken);
        var read = await journal.ReadAllAsync(TestContext.Current.CancellationToken);

        Assert.Equal(2, calls);
        Assert.Equal(JournalIssue.None, read.Issue);
        Assert.Single(read.Records);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task RealFileInspectorWithNoTrustedWriters_RefusesTheFileOnAppendAndRead()
    {
        using var dir = new TempDirectory();
        await File.WriteAllTextAsync(dir.Combine("journal.jsonl"), LineOf(Record(1)), TestContext.Current.CancellationToken);
        var journal = Open(dir, verifyFile: security => AclInspector.FindViolation(security, new HashSet<SecurityIdentifier>()));

        var ex = await Assert.ThrowsAsync<IOException>(() => journal.AppendAsync(Record(2), TestContext.Current.CancellationToken));
        var read = await journal.ReadAllAsync(TestContext.Current.CancellationToken);

        Assert.Contains("JOURNAL_INSECURE", ex.Message, StringComparison.Ordinal);
        Assert.Equal(JournalIssue.Insecure, read.Issue);
    }
}
