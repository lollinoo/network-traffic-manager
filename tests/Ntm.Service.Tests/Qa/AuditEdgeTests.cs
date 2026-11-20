using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Time.Testing;
using Ntm.Contracts;
using Ntm.Service.Audit;
using Ntm.Service.Ipc;
using Ntm.Service.Tests.Fakes;

namespace Ntm.Service.Tests.Qa;

// QA cycle 2 (SPEC 15.1, NFR-09, T23): edge cases of the audit pipeline that the per-class tests do not cover.
public sealed class AuditEdgeTests : IDisposable
{
    private const long MiB = 1024 * 1024;
    private const string DomainSid = "S-1-5-21-1111111111-2222222222-3333333333-1001";

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "ntm-qa-audit-" + Guid.NewGuid().ToString("N"));
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 3, 10, 12, 0, 0, TimeSpan.Zero));
    private readonly List<(string Message, EventLogEntryType Type, int Id)> _eventLog = [];
    private readonly List<RotatingJsonlWriter> _writers = [];

    public void Dispose()
    {
        foreach (var writer in _writers)
        {
            writer.Dispose();
        }

        if (Directory.Exists(_dir))
        {
            foreach (var file in Directory.GetFiles(_dir))
            {
                File.SetAttributes(file, FileAttributes.Normal);
            }

            Directory.Delete(_dir, recursive: true);
        }
    }

    // ----- helpers ---------------------------------------------------------------------------------------------

    private RotatingJsonlWriter NewWriter(long maxFileBytes = 50 * MiB, int retentionDays = 30, long quotaBytes = 500 * MiB, string? directory = null)
    {
        var writer = new RotatingJsonlWriter(directory ?? _dir, _time, maxFileBytes, retentionDays, quotaBytes);
        _writers.Add(writer);
        return writer;
    }

    private static byte[] Line(string text) => Encoding.UTF8.GetBytes(text);

    // 9 bytes plus the newline: exactly 10 bytes on disk.
    private static byte[] TenByteRecord(int n) => Line(string.Create(CultureInfo.InvariantCulture, $"{{\"n\":{n:D3}}}"));

    private string[] FileNames() => [.. Directory.GetFiles(_dir).Select(p => Path.GetFileName(p)).Order(StringComparer.Ordinal)];

    private string ReadFile(string name)
    {
        using var fs = new FileStream(Path.Combine(_dir, name), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(fs, Encoding.UTF8);
        return reader.ReadToEnd();
    }

    private List<string> AllJsonlLines()
    {
        var lines = new List<string>();
        if (!Directory.Exists(_dir))
        {
            return lines;
        }

        foreach (var name in FileNames())
        {
            lines.AddRange(ReadFile(name).Split('\n', StringSplitOptions.RemoveEmptyEntries));
        }

        return lines;
    }

    private void Seed(string name, int bytes)
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllBytes(Path.Combine(_dir, name), new byte[bytes]);
    }

    private sealed class Pipeline
    {
        public required AuditLog Log { get; init; }

        public required MemoryAuditSink Memory { get; init; }

        public required RecentEventsRing Ring { get; init; }

        public required RotatingJsonlWriter Writer { get; init; }
    }

    // The production fan-out: JSONL, Event Log (fake write seam) and the ring behind one AuditLog.
    private Pipeline NewPipeline(bool sourceRegistered = true, string? directory = null)
    {
        var writer = NewWriter(directory: directory);
        var memory = new MemoryAuditSink();
        var ring = new RecentEventsRing(500);
        var eventLog = new EventLogSink(() => sourceRegistered, (m, t, id) => _eventLog.Add((m, t, id)));
        var log = new AuditLog(
            _time,
            () => new AuditScope("pol-1", 3, "Monitoring"),
            new AuditRateLimiter(),
            [new JsonlAuditSink(writer), eventLog, ring, memory]);
        return new Pipeline { Log = log, Memory = memory, Ring = ring, Writer = writer };
    }

    private static AuditRecord Rec(long sequence, IReadOnlyDictionary<string, string>? context = null) =>
        new(
            sequence,
            new DateTimeOffset(2026, 11, 19, 10, 0, 0, TimeSpan.Zero).AddSeconds(sequence),
            1000,
            AuditSeverity.Information,
            "CODE_" + sequence,
            "1.0.0",
            "policy-1",
            3,
            "CORR" + sequence,
            "Monitoring",
            context ?? new Dictionary<string, string>(),
            0);

    private static AuditEntry NewEntry(AuditEventId? id, IReadOnlyDictionary<string, string>? context = null, string? rateKey = null) =>
        new(id, AuditSeverity.Warning, "QA_CODE", "CORR12345678", context, rateKey);

    private static bool IsCorrelationId(string value) =>
        value.Length == 12 && value.All(c => c is (>= 'A' and <= 'Z') or (>= '2' and <= '7'));

    // ----- event id table (SPEC 15.1) ------------------------------------------------------------------------------

    [Fact]
    public void AuditEventId_DefinedValues_AreExactlyTheSpecTable()
    {
        var actual = Enum.GetValues<AuditEventId>().Select(v => (int)v).Order().ToArray();

        Assert.Equal([1000, 1100, 1200, 1201, 1300, 1301, 1302, 1400, 1401, 1500, 1600], actual);
    }

    [Theory]
    [InlineData("ServiceLifecycle", 1000)]
    [InlineData("NetworkOrVpnChanged", 1100)]
    [InlineData("PolicyAccepted", 1200)]
    [InlineData("PolicyRejectedOrExpired", 1201)]
    [InlineData("PlanGenerated", 1300)]
    [InlineData("ExceptionApplied", 1301)]
    [InlineData("ConflictSuspended", 1302)]
    [InlineData("RollbackCompleted", 1400)]
    [InlineData("RollbackIncomplete", 1401)]
    [InlineData("ProbeFailed", 1500)]
    [InlineData("IpcAccessDenied", 1600)]
    public void AuditEventId_Name_HasSpecNumber(string name, int number)
    {
        Assert.Equal(number, (int)Enum.Parse<AuditEventId>(name));
    }

    [Fact]
    public void Write_EveryEventId_ReachesEventLogJsonlAndRingWithAllSpecFields()
    {
        var p = NewPipeline();
        var ids = Enum.GetValues<AuditEventId>();
        foreach (var id in ids)
        {
            p.Log.Write(new AuditEntry(id, AuditSeverity.Error, "CODE_" + (int)id, "CORR12345678", new Dictionary<string, string> { ["reason"] = "r" }));
        }

        Assert.Equal(ids.Select(i => (int)i), _eventLog.Select(e => e.Id));
        Assert.All(_eventLog, e => Assert.Equal(EventLogEntryType.Error, e.Type));
        var lines = AllJsonlLines();
        Assert.Equal(ids.Length, lines.Count);
        foreach (var line in lines)
        {
            using var doc = JsonDocument.Parse(line);
            var root = doc.RootElement;
            Assert.Equal(TimeSpan.Zero, root.GetProperty("utc").GetDateTimeOffset().Offset);
            Assert.False(string.IsNullOrEmpty(root.GetProperty("agentVersion").GetString()));
            Assert.Equal("pol-1", root.GetProperty("policyId").GetString());
            Assert.Equal(3, root.GetProperty("policyRevision").GetInt64());
            Assert.Equal("CORR12345678", root.GetProperty("correlationId").GetString());
            Assert.Equal("Error", root.GetProperty("severity").GetString());
            Assert.StartsWith("CODE_", root.GetProperty("code").GetString(), StringComparison.Ordinal);
            Assert.True(root.GetProperty("eventId").GetInt32() >= 1000);
        }

        Assert.Equal(ids.Length, p.Ring.Read(null, 100).Items.Count);
    }

    [Fact]
    public void Write_EventLogMessageHeader_CarriesPolicyIdRevisionCorrelationVersionAndState()
    {
        var p = NewPipeline();

        p.Log.Write(NewEntry(AuditEventId.PolicyAccepted));

        var header = Assert.Single(_eventLog).Message.Split('\n')[0];
        Assert.Contains("code=QA_CODE", header, StringComparison.Ordinal);
        Assert.Contains("policy=pol-1@3", header, StringComparison.Ordinal);
        Assert.Contains("corr=CORR12345678", header, StringComparison.Ordinal);
        Assert.Contains("ver=", header, StringComparison.Ordinal);
        Assert.Contains("state=Monitoring", header, StringComparison.Ordinal);
    }

    [Fact]
    public void Write_DefaultEntry_DoesNotThrowThroughTheWholePipeline()
    {
        var p = NewPipeline();

        var ex = Record.Exception(() => p.Log.Write(default));

        Assert.Null(ex);
    }

    // ----- Event Log source handling -----------------------------------------------------------------------------

    [Fact]
    public void Write_SourceMissing_NoEventLogWriteButJsonlAndRingStillGetEveryRecord()
    {
        var p = NewPipeline(sourceRegistered: false);

        foreach (var id in Enum.GetValues<AuditEventId>())
        {
            p.Log.Write(NewEntry(id));
        }

        Assert.Empty(_eventLog);
        Assert.Equal(11, AllJsonlLines().Count);
        Assert.Equal(11, p.Ring.Read(null, 100).Items.Count);
    }

    [Theory]
    [InlineData("io")]
    [InlineData("win32")]
    [InlineData("argument")]
    public void Write_SourceCheckFailsTransiently_NeverWritesWithoutPositiveRegistration(string failure)
    {
        var writes = 0;
        var sink = new EventLogSink(
            () => throw (failure switch
            {
                "io" => new IOException("registry hive busy"),
                "win32" => new Win32Exception(5),
                _ => new ArgumentException("bad key"),
            }),
            (_, _, _) => writes++);

        sink.Write(Rec(1));
        sink.Write(Rec(2));
        sink.Write(Rec(3));

        // Without a positive "source registered" answer the sink must not call EventLog.WriteEntry:
        // for an unregistered source the framework would try to create it (D10: never).
        Assert.Equal(0, writes);
    }

    [Theory]
    [InlineData("io")]
    [InlineData("argument")]
    public void Write_TransientWriteFailure_IsRetriedOnNextRecord(string failure)
    {
        var attempts = 0;
        var sink = new EventLogSink(
            () => true,
            (_, _, _) =>
            {
                attempts++;
                throw failure == "io" ? new IOException("disk") : new ArgumentException("too long");
            });

        sink.Write(Rec(1));
        sink.Write(Rec(2));

        Assert.Equal(2, attempts);
    }

    [Fact]
    public void Write_ConcurrentWriters_EventLogWritesAreSerialised()
    {
        var inFlight = 0;
        var maxInFlight = 0;
        var total = 0;
        var sink = new EventLogSink(
            () => true,
            (_, _, _) =>
            {
                var now = Interlocked.Increment(ref inFlight);
                InterlockedMax(ref maxInFlight, now);
                Thread.Yield();
                Interlocked.Increment(ref total);
                Interlocked.Decrement(ref inFlight);
            });

        Parallel.For(0, 400, i => sink.Write(Rec(i + 1)));

        Assert.Equal(400, total);
        Assert.Equal(1, maxInFlight);
    }

    private static void InterlockedMax(ref int target, int value)
    {
        int current;
        do
        {
            current = Volatile.Read(ref target);
            if (value <= current)
            {
                return;
            }
        }
        while (Interlocked.CompareExchange(ref target, value, current) != current);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void DefaultEventLogSink_SourceNotRegistered_DoesNotThrowAndDoesNotCreateTheSource()
    {
        // Read-only on the real machine: the registry key is only read, and the test is skipped when the MSI source
        // exists (a write would then reach the real Application log).
        Assert.SkipWhen(EventLogSink.IsSourceRegistered(), "NetworkTrafficManager event source is registered on this machine.");
        var sink = new EventLogSink();

        var ex = Record.Exception(() =>
        {
            sink.Write(Rec(1));
            sink.Write(Rec(2));
        });

        Assert.Null(ex);
        Assert.False(EventLogSink.IsSourceRegistered());
    }

    // ----- Event Log message formatter ---------------------------------------------------------------------------

    [Fact]
    public void Format_HostileHeaderFields_CannotForgeExtraLinesOrInsertionStrings()
    {
        var record = new AuditRecord(
            1, _time.GetUtcNow(), 1200, AuditSeverity.Information,
            "CODE\nforged=1", "1.0\r\nforged=2", "pol\n%1%2\0", 5, "CORR\nforged=3", "State\nforged=4", new Dictionary<string, string>(), 0);

        var message = EventLogMessageFormatter.Format(record);

        Assert.DoesNotContain('\n', message);
        Assert.DoesNotContain('%', message);
        Assert.DoesNotContain('\0', message);
        Assert.StartsWith("code=CODE forged=1 ", message, StringComparison.Ordinal);
    }

    [Fact]
    public void Format_HostileContextKey_CannotForgeExtraLines()
    {
        var context = new Dictionary<string, string> { ["a\nb=c"] = "v" };

        var message = EventLogMessageFormatter.Format(Rec(1, context));

        Assert.Equal(2, message.Split('\n').Length);
        Assert.EndsWith("\na b=c=v", message, StringComparison.Ordinal);
    }

    [Fact]
    public void Format_MessageExactlyAtLimit_IsNotTruncated_OneCharMoreIsCutToLimit()
    {
        var headerLength = EventLogMessageFormatter.Format(Rec(1)).Length;
        var filler = EventLogMessageFormatter.MaxChars - headerLength - "\nk=".Length;

        var exact = EventLogMessageFormatter.Format(Rec(1, new Dictionary<string, string> { ["k"] = new string('x', filler) }));
        var over = EventLogMessageFormatter.Format(Rec(1, new Dictionary<string, string> { ["k"] = new string('x', filler + 1) }));

        Assert.Equal(EventLogMessageFormatter.MaxChars, exact.Length);
        Assert.Equal(EventLogMessageFormatter.MaxChars, over.Length);
        Assert.Equal(new string('x', filler), exact[^filler..]);
    }

    [Fact]
    public void Format_SurrogatePairEndsExactlyAtLimit_KeepsBothHalves()
    {
        var headerLength = EventLogMessageFormatter.Format(Rec(1)).Length;
        var filler = EventLogMessageFormatter.MaxChars - 2 - headerLength - "\nk=".Length;
        var context = new Dictionary<string, string> { ["k"] = new string('x', filler) + "\U0001F600" + "tail" };

        var message = EventLogMessageFormatter.Format(Rec(1, context));

        Assert.Equal(EventLogMessageFormatter.MaxChars, message.Length);
        Assert.True(char.IsLowSurrogate(message[^1]));
        Assert.True(char.IsHighSurrogate(message[^2]));
    }

    // ----- sanitisation applied to every message -----------------------------------------------------------------

    [Fact]
    public void Write_AddressesMacsAndSecretsInContext_AreAbsentFromEveryOutput()
    {
        var p = NewPipeline();
        var ctx = new Dictionary<string, string>
        {
            ["reason"] = "from 192.168.77.20 via fe80::abcd:1234:5678:9abc mac 00:11:22:33:44:55 token=hunter2secret",
            ["errors"] = "dial 172.16.31.7:443 failed; Bearer abcdef0123456789",
            ["evidence"] = "gw 10.99.88.77",
        };

        p.Log.Write(NewEntry(AuditEventId.ProbeFailed, ctx));

        var outputs = new List<string>(AllJsonlLines());
        outputs.AddRange(_eventLog.Select(e => e.Message));
        outputs.AddRange(p.Ring.Read(null, 10).Items.SelectMany(i => i.Context.Values));
        var all = string.Join('\n', outputs);
        foreach (var leak in new[] { "192.168.77.20", "abcd:1234:5678", "00:11:22:33:44:55", "hunter2secret", "172.16.31.7", "abcdef0123456789", "10.99.88.77" })
        {
            Assert.DoesNotContain(leak, all, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("10.20.30.\u00004", "10.20.30.")]
    [InlineData("10.20.%30.40", "10.20.30.")]
    [InlineData("192.168.%1.\u00007", "192.168.1.")]
    public void Write_AddressSplitByPercentOrNul_IsStillMaskedAfterStripping(string value, string leak)
    {
        var p = NewPipeline();

        p.Log.Write(NewEntry(AuditEventId.ProbeFailed, new Dictionary<string, string> { ["reason"] = value }));

        var record = Assert.Single(p.Memory.Records);
        Assert.DoesNotContain(leak, record.Context["reason"], StringComparison.Ordinal);
        Assert.DoesNotContain(leak, Assert.Single(_eventLog).Message, StringComparison.Ordinal);
        Assert.DoesNotContain(leak, Assert.Single(AllJsonlLines()), StringComparison.Ordinal);
    }

    [Fact]
    public void Write_ContextValueNull_RecordIsStillDelivered()
    {
        var p = NewPipeline();
        var ctx = new Dictionary<string, string> { ["reason"] = null!, ["count"] = "2" };

        var ex = Record.Exception(() => p.Log.Write(NewEntry(AuditEventId.ProbeFailed, ctx)));

        Assert.Null(ex);
        var record = Assert.Single(p.Memory.Records);
        Assert.Equal("2", record.Context["count"]);
    }

    // ----- ring privacy (T23) ------------------------------------------------------------------------------------

    [Fact]
    public void Ring_AfterAuditLog_NeverExposesCallerSidPrefixGuidExceptionTypeOrAddresses()
    {
        var p = NewPipeline();
        var ctx = new Dictionary<string, string>
        {
            ["callerSid"] = DomainSid,
            ["prefix"] = "10.20.0.0/16",
            ["interfaceGuid"] = "6f9619ff-8b86-d011-b42d-00c04fc964ff",
            ["exceptionType"] = "System.InvalidOperationException",
            ["operation"] = "ReloadPolicy",
            ["runId"] = "run-1",
            ["reason"] = $"user {DomainSid} from 192.168.1.20 and fe80::abcd:1234",
            ["probeId"] = "dns-internal",
        };

        p.Log.Write(NewEntry(AuditEventId.IpcAccessDenied, ctx));

        var item = Assert.Single(p.Ring.Read(null, 10).Items);
        var flat = string.Join('|', item.Context.Select(kv => kv.Key + "=" + kv.Value)) + "|" + item.Code + "|" + item.CorrelationId;
        Assert.All(item.Context.Keys, k => Assert.True(AuditContextPolicy.IsRingVisible(k), k));
        foreach (var leak in new[] { "S-1-5-21", "callerSid", "10.20.0.0", "6f9619ff", "InvalidOperation", "192.168.1.20", "abcd:1234", "ReloadPolicy" })
        {
            Assert.DoesNotContain(leak, flat, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Ring_IpcAccessDeniedThroughAdapter_ShowsOnlyTheReasonKey()
    {
        var p = NewPipeline();
        var adapter = new IpcAuditAdapter(p.Log);

        adapter.Record(new IpcAuditEvent(IpcAuditKind.AccessDenied, IpcErrorCode.AccessDenied, IpcOperation.ReloadPolicy, DomainSid, 3, 4242));

        var item = Assert.Single(p.Ring.Read(null, 10).Items);
        Assert.Equal(1600, item.EventId);
        Assert.Equal(["reason"], item.Context.Keys);
    }

    [Fact]
    public void Ring_CapacityOne_KeepsOnlyNewestAndHasNoCursor()
    {
        var ring = new RecentEventsRing(1);
        ring.Write(Rec(1));
        ring.Write(Rec(2));
        ring.Write(Rec(3));

        var page = ring.Read(null, 1);

        Assert.Equal([3L], page.Items.Select(i => i.Sequence));
        Assert.Null(page.NextCursor);
    }

    [Fact]
    public void Ring_CursorAtOrBelowOldestSequence_ReturnsEmptyPage()
    {
        var ring = new RecentEventsRing(5);
        for (var i = 1; i <= 3; i++)
        {
            ring.Write(Rec(i));
        }

        Assert.Empty(ring.Read(1, 10).Items);
        Assert.Equal([1L], ring.Read(2, 10).Items.Select(i => i.Sequence));
    }

    [Fact]
    public void Ring_CursorLongMaxValue_ReturnsFirstPage()
    {
        var ring = new RecentEventsRing(5);
        ring.Write(Rec(1));
        ring.Write(Rec(2));

        var page = ring.Read(long.MaxValue, 10);

        Assert.Equal([2L, 1L], page.Items.Select(i => i.Sequence));
    }

    [Fact]
    public void Ring_NewEventsBetweenPages_DoNotShiftOrDuplicateOlderPage()
    {
        var ring = new RecentEventsRing(500);
        for (var i = 1; i <= 10; i++)
        {
            ring.Write(Rec(i));
        }

        var first = ring.Read(null, 3);
        ring.Write(Rec(11));
        ring.Write(Rec(12));
        var second = ring.Read(first.NextCursor, 3);

        Assert.Equal([10L, 9L, 8L], first.Items.Select(i => i.Sequence));
        Assert.Equal([7L, 6L, 5L], second.Items.Select(i => i.Sequence));
    }

    [Fact]
    public void Ring_ReadPageContext_CannotBeMutatedByTheCaller()
    {
        var ring = new RecentEventsRing(5);
        ring.Write(Rec(1, new Dictionary<string, string> { ["probeId"] = "a" }));

        var context = ring.Read(null, 1).Items[0].Context;

        Assert.False(context is IDictionary<string, string> { IsReadOnly: false });
    }

    // ----- rate limiter ------------------------------------------------------------------------------------------

    [Fact]
    public void RateLimiter_EntryWithoutEventId_UsesTheFifteenMinuteDefaultWindow()
    {
        var limiter = new AuditRateLimiter();
        var entry = NewEntry(null, rateKey: "k");
        var start = _time.GetUtcNow();

        Assert.True(limiter.TryPass(entry, start, out _));
        Assert.False(limiter.TryPass(entry, start + TimeSpan.FromSeconds(899), out _));
        Assert.True(limiter.TryPass(entry, start + TimeSpan.FromSeconds(900), out var suppressed));
        Assert.Equal(1, suppressed);
    }

    [Fact]
    public void RateLimiter_ConcurrentIdenticalEntries_ExactlyOnePassesAndAllOthersAreCounted()
    {
        var limiter = new AuditRateLimiter();
        var entry = NewEntry(AuditEventId.IpcAccessDenied, rateKey: "AccessDenied:S-1");
        var now = _time.GetUtcNow();
        var passed = 0;

        Parallel.For(0, 8000, _ =>
        {
            if (limiter.TryPass(entry, now, out _))
            {
                Interlocked.Increment(ref passed);
            }
        });

        Assert.Equal(1, passed);
        Assert.True(limiter.TryPass(entry, now + TimeSpan.FromSeconds(60), out var suppressed));
        Assert.Equal(7999, suppressed);
    }

    [Fact]
    public void Write_IpcDeniedFlood_OneRecordPerSidPerMinuteWithSuppressedCountAtWindowEnd()
    {
        var p = NewPipeline();
        var adapter = new IpcAuditAdapter(p.Log);
        var denied = new IpcAuditEvent(IpcAuditKind.AccessDenied, IpcErrorCode.AccessDenied, IpcOperation.GetStatus, DomainSid, 1, 1);

        for (var i = 0; i < 100; i++)
        {
            adapter.Record(denied);
        }

        _time.Advance(TimeSpan.FromSeconds(59));
        adapter.Record(denied);
        Assert.Single(p.Memory.Records);
        Assert.Single(_eventLog);

        // window end: the latest of the 100 suppressed attempts is written, carrying the 99 others
        _time.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(2, p.Memory.Records.Count);
        Assert.Equal(99, p.Memory.Records[1].Suppressed);
        Assert.Equal([1L, 2L], p.Memory.Records.Select(r => r.Sequence));
        Assert.Equal(2, _eventLog.Count);
        Assert.Contains("suppressed=99", _eventLog[1].Message, StringComparison.Ordinal);

        // a new window started with that record: the next attempt is suppressed again
        adapter.Record(denied);
        Assert.Equal(2, p.Memory.Records.Count);
    }

    [Fact]
    public void Write_IpcDeniedFromDifferentSids_AreNotSuppressedAgainstEachOther()
    {
        var p = NewPipeline();
        var adapter = new IpcAuditAdapter(p.Log);

        for (var i = 0; i < 20; i++)
        {
            adapter.Record(new IpcAuditEvent(IpcAuditKind.AccessDenied, null, null, $"S-1-5-21-1-2-3-{1000 + i}", 1, 1));
        }

        Assert.Equal(20, p.Memory.Records.Count);
    }

    [Fact]
    public void Write_SuppressedRecords_DoNotConsumeSequenceNumbersNorReachTheRing()
    {
        var p = NewPipeline();
        var entry = NewEntry(AuditEventId.ConflictSuspended, rateKey: "ex-1");

        for (var i = 0; i < 5; i++)
        {
            p.Log.Write(entry);
        }

        p.Log.Write(NewEntry(AuditEventId.PolicyAccepted));

        Assert.Equal([1L, 2L], p.Memory.Records.Select(r => r.Sequence));
        Assert.Equal(2, p.Ring.Read(null, 10).Items.Count);
        Assert.Equal(2, AllJsonlLines().Count);
    }

    // ----- IpcAuditAdapter ---------------------------------------------------------------------------------------

    [Fact]
    public void Record_OnlyAccessDeniedAndSquatReachTheEventLog_OthersStayInJsonlAndRing()
    {
        var p = NewPipeline();
        var adapter = new IpcAuditAdapter(p.Log);

        foreach (var kind in Enum.GetValues<IpcAuditKind>())
        {
            adapter.Record(new IpcAuditEvent(kind, null, null, null, null, null));
        }

        Assert.Equal(2, _eventLog.Count);
        Assert.All(_eventLog, e => Assert.Equal(1600, e.Id));
        Assert.All(_eventLog, e => Assert.Equal(EventLogEntryType.Warning, e.Type));
        Assert.Equal(Enum.GetValues<IpcAuditKind>().Length, AllJsonlLines().Count);
    }

    [Fact]
    public void Record_CorrelationIds_AreServerGeneratedWellFormedAndUnique()
    {
        var log = new CapturingLog();
        var adapter = new IpcAuditAdapter(log);

        for (var i = 0; i < 5000; i++)
        {
            adapter.Record(new IpcAuditEvent(IpcAuditKind.BadRequest, null, null, null, null, null));
        }

        Assert.All(log.Entries, e => Assert.True(IsCorrelationId(e.CorrelationId), e.CorrelationId));
        Assert.Equal(5000, log.Entries.Select(e => e.CorrelationId).Distinct().Count());
    }

    [Fact]
    public void Correlation_New_UsesBase32AlphabetAndNeverRepeatsInABurst()
    {
        var ids = Enumerable.Range(0, 20_000).Select(_ => Correlation.New()).ToList();

        Assert.All(ids, id => Assert.True(IsCorrelationId(id), id));
        Assert.Equal(ids.Count, ids.Distinct().Count());
    }

    [Fact]
    public void Record_HostileSid_CannotForgeEventLogLines()
    {
        var p = NewPipeline();
        var adapter = new IpcAuditAdapter(p.Log);

        adapter.Record(new IpcAuditEvent(
            IpcAuditKind.AccessDenied, IpcErrorCode.AccessDenied, IpcOperation.GetStatus, "evil\nstate=Forged%1\0\r\ncode=FORGED", 1, 2));

        var record = Assert.Single(p.Memory.Records);
        var message = Assert.Single(_eventLog).Message;
        Assert.Equal(1 + record.Context.Count(kv => !AuditContextPolicy.IsCallerIdentity(kv.Key)), message.Split('\n').Length);
        Assert.DoesNotContain("\nstate=Forged", message, StringComparison.Ordinal);
        Assert.DoesNotContain("\ncode=FORGED", message, StringComparison.Ordinal);
        Assert.DoesNotContain('%', message);
    }

    [Fact]
    public void Record_AccessDeniedThroughAuditLog_KeepsCallerSidInJsonlOnly()
    {
        // The caller SID is forensic data of the JSONL file (admin/service ACL); the sanitiser must not turn every
        // domain SID into [REDACTED], and the world-readable Application log never gets it.
        var p = NewPipeline();
        var adapter = new IpcAuditAdapter(p.Log);

        adapter.Record(new IpcAuditEvent(IpcAuditKind.AccessDenied, IpcErrorCode.AccessDenied, IpcOperation.ReloadPolicy, DomainSid, 3, 4242));

        var record = Assert.Single(p.Memory.Records);
        Assert.Equal(DomainSid, record.Context["callerSid"]);
        Assert.Contains(DomainSid, Assert.Single(AllJsonlLines()), StringComparison.Ordinal);
        Assert.DoesNotContain(DomainSid, Assert.Single(_eventLog).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Record_AccessDeniedThroughAuditLog_KeepsSessionAndPidInJsonlButNeverInTheEventLogOrTheRing()
    {
        var p = NewPipeline();
        var adapter = new IpcAuditAdapter(p.Log);

        adapter.Record(new IpcAuditEvent(IpcAuditKind.AccessDenied, IpcErrorCode.AccessDenied, IpcOperation.ReloadPolicy, DomainSid, 3, 4242));

        var record = Assert.Single(p.Memory.Records);
        Assert.Equal("3", record.Context["sessionId"]);
        Assert.Equal("4242", record.Context["clientPid"]);
        var line = Assert.Single(AllJsonlLines());
        Assert.Contains("\"sessionId\":\"3\"", line, StringComparison.Ordinal);
        Assert.Contains("\"clientPid\":\"4242\"", line, StringComparison.Ordinal);
        var message = Assert.Single(_eventLog).Message;
        foreach (var identity in new[] { "S-1-5", "callerSid", "sessionId", "clientPid", "4242" })
        {
            Assert.DoesNotContain(identity, message, StringComparison.Ordinal);
        }

        var item = Assert.Single(p.Ring.Read(null, 10).Items);
        Assert.DoesNotContain(item.Context.Keys, k => k is "sessionId" or "clientPid" or "callerSid");
    }

    [Fact]
    public void Record_AccessDeniedThroughAuditLog_EventLogSaysDeniedWithOperationAndTheCorrelationIdOfTheJsonlRecord()
    {
        var p = NewPipeline();
        var adapter = new IpcAuditAdapter(p.Log);

        adapter.Record(new IpcAuditEvent(IpcAuditKind.AccessDenied, IpcErrorCode.AccessDenied, IpcOperation.ReloadPolicy, DomainSid, 3, 4242));

        var record = Assert.Single(p.Memory.Records);
        var entry = Assert.Single(_eventLog);
        Assert.Equal(1600, entry.Id);
        Assert.Contains("code=IPC_ACCESS_DENIED", entry.Message, StringComparison.Ordinal);
        Assert.Contains("operation=ReloadPolicy", entry.Message, StringComparison.Ordinal);
        Assert.Contains("corr=" + record.CorrelationId, entry.Message, StringComparison.Ordinal);
        Assert.Contains("\"" + record.CorrelationId + "\"", Assert.Single(AllJsonlLines()), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Record_ConcurrentSquatAndDeniedFlood_FlagIsSetAndNothingThrows()
    {
        var p = NewPipeline();
        var adapter = new IpcAuditAdapter(p.Log);
        var ct = TestContext.Current.CancellationToken;

        var tasks = Enumerable.Range(0, 8).Select(t => Task.Run(
            () =>
            {
                for (var i = 0; i < 200; i++)
                {
                    adapter.Record(new IpcAuditEvent(
                        t == 0 && i == 100 ? IpcAuditKind.ListenerSquatted : IpcAuditKind.AccessDenied, null, null, $"S-1-5-21-1-2-3-{t}", 1, i));
                }
            },
            ct));
        await Task.WhenAll(tasks);

        Assert.True(adapter.ListenerSquatted);
    }

    // ----- RotatingJsonlWriter -----------------------------------------------------------------------------------

    [Fact]
    public void Constructor_BlankDirectoryOrNullTime_Throws()
    {
        Assert.ThrowsAny<ArgumentException>(() => new RotatingJsonlWriter(" ", _time, MiB, 30, MiB));
        Assert.Throws<ArgumentNullException>(() => new RotatingJsonlWriter(_dir, null!, MiB, 30, MiB));
    }

    [Fact]
    public void Append_RecordExactlyAtCap_IsWrittenAndOneByteMoreIsDropped()
    {
        var writer = NewWriter(maxFileBytes: 10);

        writer.Append(TenByteRecord(1));
        writer.Append(Line("{\"n\":0001}"));

        Assert.Equal(1, writer.DroppedCount);
        Assert.Equal(["ntm-20260310.jsonl"], FileNames());
        Assert.Equal(10, new FileInfo(Path.Combine(_dir, "ntm-20260310.jsonl")).Length);
    }

    [Fact]
    public void Append_RecordLargerThanQuota_IsDroppedEvenWhenFileCapIsHigher()
    {
        var writer = NewWriter(maxFileBytes: 1000, quotaBytes: 15);

        writer.Append(TenByteRecord(1));
        writer.Append(Line("{\"too\":\"bigger\"}"));

        Assert.Equal(1, writer.DroppedCount);
        Assert.Equal("{\"n\":001}\n", ReadFile("ntm-20260310.jsonl"));
    }

    [Fact]
    public void Append_RestartWithFullFileOfTheDay_DoesNotExceedTheFileCap()
    {
        // NFR-09: 50 MiB limit per log file. A restart resumes the newest file; when that file is already full the
        // next record must roll to the next index instead of growing the file past the cap.
        Seed("ntm-20260310.jsonl", 20);
        var writer = NewWriter(maxFileBytes: 20);

        writer.Append(TenByteRecord(1));

        Assert.All(Directory.GetFiles(_dir), p => Assert.True(new FileInfo(p).Length <= 20, p));
        Assert.Equal(["ntm-20260310.001.jsonl", "ntm-20260310.jsonl"], FileNames());
    }

    [Fact]
    public void Append_ManyRollsInOneDay_FileNamesStayParseableSoQuotaAndRetentionKeepWorking()
    {
        // More than 999 rolls in a day: every file must still be listed (and therefore purged) by the writer.
        var writer = NewWriter(maxFileBytes: 10, quotaBytes: 50);

        for (var i = 0; i < 1100; i++)
        {
            writer.Append(TenByteRecord(i % 1000));
        }

        var names = FileNames();
        Assert.All(names, n => Assert.True(IsLogFileName(n), n));
        Assert.True(names.Length <= 6, string.Join(",", names.Take(10)) + $" ({names.Length} files)");
    }

    private static bool IsLogFileName(string name)
    {
        // ntm-yyyyMMdd.jsonl or ntm-yyyyMMdd.NNN.jsonl (NNN is zero-padded to three digits and grows past 999)
        if (!name.StartsWith("ntm-", StringComparison.Ordinal) || !name.EndsWith(".jsonl", StringComparison.Ordinal))
        {
            return false;
        }

        var middle = name[4..^6];
        var parts = middle.Split('.');
        return parts.Length is 1 or 2
            && parts[0].Length == 8
            && parts[0].All(char.IsAsciiDigit)
            && (parts.Length == 1 || (parts[1].Length >= 3 && parts[1].All(char.IsAsciiDigit)));
    }

    [Fact]
    public void Append_JustBeforeAndAtUtcMidnight_RollsExactlyAtMidnight()
    {
        var writer = NewWriter();
        _time.SetUtcNow(new DateTimeOffset(2026, 3, 10, 23, 59, 59, 999, TimeSpan.Zero));
        writer.Append(Line("{\"a\":1}"));

        writer.Append(Line("{\"a\":2}"));
        Assert.Equal(["ntm-20260310.jsonl"], FileNames());

        _time.SetUtcNow(new DateTimeOffset(2026, 3, 11, 0, 0, 0, TimeSpan.Zero));
        writer.Append(Line("{\"a\":3}"));

        Assert.Equal(["ntm-20260310.jsonl", "ntm-20260311.jsonl"], FileNames());
        Assert.Equal("{\"a\":1}\n{\"a\":2}\n", ReadFile("ntm-20260310.jsonl"));
    }

    [Fact]
    public void Append_ClockMovesBackToAnEarlierDay_WritesThereWithoutLosingOrThrowing()
    {
        var clock = new SettableTime(new DateTimeOffset(2026, 3, 10, 12, 0, 0, TimeSpan.Zero));
        var writer = new RotatingJsonlWriter(_dir, clock, 50 * MiB, 30, 500 * MiB);
        _writers.Add(writer);
        writer.Append(Line("{\"a\":1}"));

        clock.Now = new DateTimeOffset(2026, 3, 9, 12, 0, 0, TimeSpan.Zero);
        var ex = Record.Exception(() => writer.Append(Line("{\"a\":2}")));

        Assert.Null(ex);
        Assert.Equal(0, writer.DroppedCount);
        Assert.Equal(["ntm-20260309.jsonl", "ntm-20260310.jsonl"], FileNames());
        Assert.Equal("{\"a\":1}\n", ReadFile("ntm-20260310.jsonl"));
    }

    [Fact]
    public void Append_ExpiredFileLockedByAnotherProcess_IsKeptAndAppendStillSucceeds()
    {
        Seed("ntm-20260101.jsonl", 10);
        var writer = NewWriter(retentionDays: 30);

        using (new FileStream(Path.Combine(_dir, "ntm-20260101.jsonl"), FileMode.Open, FileAccess.Read, FileShare.None))
        {
            writer.Append(Line("{\"a\":1}"));
        }

        Assert.Equal(0, writer.DroppedCount);
        Assert.Equal(["ntm-20260101.jsonl", "ntm-20260310.jsonl"], FileNames());
        Assert.Equal("{\"a\":1}\n", ReadFile("ntm-20260310.jsonl"));
    }

    [Fact]
    public void Append_ExpiredFileLockedThenReleased_IsDeletedOnTheNextRoll()
    {
        Seed("ntm-20260101.jsonl", 10);
        var writer = NewWriter(maxFileBytes: 10, retentionDays: 30);
        using (new FileStream(Path.Combine(_dir, "ntm-20260101.jsonl"), FileMode.Open, FileAccess.Read, FileShare.None))
        {
            writer.Append(TenByteRecord(1));
        }

        writer.Append(TenByteRecord(2));

        Assert.DoesNotContain("ntm-20260101.jsonl", FileNames());
    }

    [Fact]
    public void Append_DayFileIsReadOnly_DropsWithoutThrowingAndRecoversOnTheNextDay()
    {
        Seed("ntm-20260310.jsonl", 0);
        File.SetAttributes(Path.Combine(_dir, "ntm-20260310.jsonl"), FileAttributes.ReadOnly);
        var writer = NewWriter();

        var ex = Record.Exception(() => writer.Append(Line("{\"a\":1}")));

        Assert.Null(ex);
        Assert.Equal(1, writer.DroppedCount);

        _time.SetUtcNow(new DateTimeOffset(2026, 3, 11, 0, 0, 5, TimeSpan.Zero));
        writer.Append(Line("{\"a\":2}"));

        Assert.Equal(1, writer.DroppedCount);
        Assert.Equal("{\"a\":2}\n", ReadFile("ntm-20260311.jsonl"));
    }

    [Fact]
    public void Append_DirectoryCannotBeCreatedThenBecomesAvailable_RecoversOnNextRecord()
    {
        var blocker = Path.Combine(Path.GetTempPath(), "ntm-qa-blocker-" + Guid.NewGuid().ToString("N"));
        File.WriteAllText(blocker, "x");
        try
        {
            var writer = NewWriter(directory: Path.Combine(blocker, "logs"));
            writer.Append(Line("{\"a\":1}"));
            Assert.Equal(1, writer.DroppedCount);

            File.Delete(blocker);
            Directory.CreateDirectory(blocker);
            writer.Append(Line("{\"a\":2}"));

            Assert.Equal(1, writer.DroppedCount);
            using var fs = new FileStream(
                Path.Combine(blocker, "logs", "ntm-20260310.jsonl"), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(fs, Encoding.UTF8);
            Assert.Equal("{\"a\":2}\n", reader.ReadToEnd());
        }
        finally
        {
            if (File.Exists(blocker))
            {
                File.Delete(blocker);
            }

            if (Directory.Exists(blocker))
            {
                Directory.Delete(blocker, recursive: true);
            }
        }
    }

    [Fact]
    public void Append_FilesWithInvalidCalendarDateOrForeignNames_AreNeverTouched()
    {
        Seed("ntm-20261340.jsonl", 10);
        Seed("ntm-20260230.jsonl", 10);
        Seed("ntm-20250101.txt", 10);
        Seed("ntm-2025010.jsonl", 10);
        Seed("ntm-20250101.1.jsonl", 10);
        var writer = NewWriter(retentionDays: 1, quotaBytes: 20);

        writer.Append(Line("{\"a\":1}"));

        Assert.Equal(
            ["ntm-2025010.jsonl", "ntm-20250101.1.jsonl", "ntm-20250101.txt", "ntm-20260230.jsonl", "ntm-20260310.jsonl", "ntm-20261340.jsonl"],
            FileNames());
    }

    [Fact]
    public void Configure_ShrinkingRetentionWhileOpen_DeletesNewlyExpiredFiles()
    {
        Seed("ntm-20260306.jsonl", 10);
        Seed("ntm-20260308.jsonl", 10);
        Seed("ntm-20260309.jsonl", 10);
        var writer = NewWriter(retentionDays: 30);
        writer.Append(Line("{\"a\":1}"));
        Assert.Equal(4, FileNames().Length);

        writer.Configure(50 * MiB, 1, 500 * MiB);

        Assert.Equal(["ntm-20260309.jsonl", "ntm-20260310.jsonl"], FileNames());
    }

    [Fact]
    public void Configure_NonPositiveLimits_AreClampedAndNeverThrow()
    {
        var writer = NewWriter();
        writer.Append(Line("{\"a\":1}"));

        var ex = Record.Exception(() => writer.Configure(-5, -5, -5));
        writer.Append(TenByteRecord(1));

        Assert.Null(ex);
        Assert.Equal(1, writer.DroppedCount);
        Assert.Equal("{\"a\":1}\n", ReadFile("ntm-20260310.jsonl"));
    }

    [Fact]
    public void Dispose_Twice_DoesNotThrowAndFurtherAppendsAreIgnored()
    {
        var writer = NewWriter();
        writer.Append(Line("{\"a\":1}"));

        writer.Dispose();
        var ex = Record.Exception(writer.Dispose);
        writer.Append(Line("{\"a\":2}"));
        writer.Configure(MiB, 30, MiB);

        Assert.Null(ex);
        Assert.Equal("{\"a\":1}\n", ReadFile("ntm-20260310.jsonl"));
    }

    [Fact]
    public async Task Append_ConcurrentDispose_NeverThrows()
    {
        var writer = NewWriter();
        var ct = TestContext.Current.CancellationToken;

        var appenders = Enumerable.Range(0, 4).Select(_ => Task.Run(
            () =>
            {
                for (var i = 0; i < 500; i++)
                {
                    writer.Append(Line("{\"a\":1}"));
                }
            },
            ct)).ToList();
        var disposer = Task.Run(
            async () =>
            {
                await Task.Delay(5, ct);
                writer.Dispose();
            },
            ct);

        await Task.WhenAll([.. appenders, disposer]);

        Assert.All(AllJsonlLines(), l => Assert.Equal("{\"a\":1}", l));
    }

    // ----- disk-full / locked file never breaks the audit pipeline -------------------------------------------------

    [Fact]
    public void Write_JsonlDirectoryUnusable_OtherSinksStillReceiveEveryRecordAndNothingThrows()
    {
        var blocker = Path.Combine(Path.GetTempPath(), "ntm-qa-blocker-" + Guid.NewGuid().ToString("N"));
        File.WriteAllText(blocker, "x");
        try
        {
            var p = NewPipeline(directory: Path.Combine(blocker, "logs"));

            var ex = Record.Exception(() =>
            {
                for (var i = 0; i < 5; i++)
                {
                    p.Log.Write(NewEntry(AuditEventId.PolicyAccepted));
                }
            });

            Assert.Null(ex);
            Assert.Equal(5, p.Writer.DroppedCount);
            Assert.Equal(5, p.Memory.Records.Count);
            Assert.Equal(5, _eventLog.Count);
            Assert.Equal(5, p.Ring.Read(null, 10).Items.Count);
        }
        finally
        {
            File.Delete(blocker);
        }
    }

    [Fact]
    public void Write_JsonlFileLockedExclusively_ServiceKeepsRunningAndResumesWhenReleased()
    {
        Directory.CreateDirectory(_dir);
        var path = Path.Combine(_dir, "ntm-20260310.jsonl");
        var p = NewPipeline();

        using (new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
        {
            var ex = Record.Exception(() => p.Log.Write(NewEntry(AuditEventId.PolicyAccepted)));
            Assert.Null(ex);
        }

        p.Log.Write(NewEntry(AuditEventId.PolicyRejectedOrExpired));

        Assert.Equal(1, p.Writer.DroppedCount);
        Assert.Equal(2, p.Memory.Records.Count);
        var line = Assert.Single(AllJsonlLines());
        using var doc = JsonDocument.Parse(line);
        Assert.Equal(1201, doc.RootElement.GetProperty("eventId").GetInt32());
    }

    [Fact]
    public void Write_EventLogSinkThrowsEveryTime_JsonlAndRingStillGetTheRecord()
    {
        var writer = NewWriter();
        var ring = new RecentEventsRing(10);
        var throwing = new EventLogSink(() => true, (_, _, _) => throw new Win32Exception(1717));
        var log = new AuditLog(_time, () => new AuditScope(null, null, null), new AuditRateLimiter(), [throwing, new JsonlAuditSink(writer), ring]);

        log.Write(NewEntry(AuditEventId.RollbackIncomplete));
        log.Write(NewEntry(AuditEventId.RollbackIncomplete));

        Assert.Equal(2, AllJsonlLines().Count);
        Assert.Equal(2, ring.Read(null, 10).Items.Count);
    }

    // FakeTimeProvider refuses to go back in time; a wall clock can (NTP step, manual change).
    private sealed class SettableTime(DateTimeOffset start) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = start;

        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class CapturingLog : IAuditLog
    {
        public List<AuditEntry> Entries { get; } = [];

        public void Write(AuditEntry entry) => Entries.Add(entry);
    }
}
