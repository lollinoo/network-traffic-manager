using Microsoft.Extensions.Time.Testing;
using Ntm.Service.Audit;
using Ntm.Service.Hosting;

namespace Ntm.Service.Tests.Audit;

public sealed class AuditLogTests
{
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 11, 19, 10, 0, 0, TimeSpan.Zero));
    private readonly CapturingSink _sink = new();
    private AuditScope _scope = new("policy-1", 7, "Monitoring");

    private AuditLog Create(params IAuditSink[] extra) =>
        new(_time, () => _scope, new AuditRateLimiter(), [_sink, .. extra]);

    private static AuditEntry Entry(string code = "POLICY_ACCEPTED", string? rateKey = null, IReadOnlyDictionary<string, string>? ctx = null) =>
        new(AuditEventId.PolicyAccepted, AuditSeverity.Information, code, "CORR12345678", ctx, rateKey);

    [Fact]
    public void Write_AllSpec151FieldsPresent()
    {
        var log = Create();

        log.Write(Entry(ctx: new Dictionary<string, string> { ["mode"] = "DiagnosticsOnly" }));

        var r = Assert.Single(_sink.Records);
        Assert.Equal(_time.GetUtcNow(), r.Utc);
        Assert.Equal(TimeSpan.Zero, r.Utc.Offset);
        Assert.Equal(1200, r.EventId);
        Assert.Equal(AuditSeverity.Information, r.Severity);
        Assert.Equal("POLICY_ACCEPTED", r.Code);
        Assert.Equal(AgentVersion.Value, r.AgentVersion);
        Assert.Equal("policy-1", r.PolicyId);
        Assert.Equal(7, r.PolicyRevision);
        Assert.Equal("CORR12345678", r.CorrelationId);
        Assert.Equal("Monitoring", r.State);
        Assert.Equal("DiagnosticsOnly", r.Context["mode"]);
        Assert.Equal(0, r.Suppressed);
    }

    [Fact]
    public void Write_NullEventId_RecordHasNullEventId()
    {
        Create().Write(Entry() with { EventId = null });

        Assert.Null(Assert.Single(_sink.Records).EventId);
    }

    [Fact]
    public void Write_NullContext_RecordHasEmptyContext()
    {
        Create().Write(Entry());

        Assert.Empty(Assert.Single(_sink.Records).Context);
    }

    [Fact]
    public void Write_ScopeReadPerWrite()
    {
        var log = Create();
        log.Write(Entry());
        _scope = new AuditScope(null, null, "Stopped");

        log.Write(Entry());

        Assert.Equal("Monitoring", _sink.Records[0].State);
        Assert.Null(_sink.Records[1].PolicyId);
        Assert.Null(_sink.Records[1].PolicyRevision);
        Assert.Equal("Stopped", _sink.Records[1].State);
    }

    [Fact]
    public void Write_ScopeThrows_RecordStillWrittenWithEmptyScope()
    {
        var log = new AuditLog(_time, () => throw new InvalidOperationException("boom"), new AuditRateLimiter(), [_sink]);

        log.Write(Entry());

        var r = Assert.Single(_sink.Records);
        Assert.Null(r.PolicyId);
        Assert.Null(r.PolicyRevision);
        Assert.Null(r.State);
    }

    [Fact]
    public void Write_SequenceIncreasesByOne()
    {
        var log = Create();

        log.Write(Entry());
        log.Write(Entry());
        log.Write(Entry());

        Assert.Equal([1L, 2L, 3L], _sink.Records.Select(r => r.Sequence));
    }

    [Fact]
    public void Write_ThrowingSink_IsolatedAndOthersStillReceive()
    {
        var second = new CapturingSink();
        var log = Create(new ThrowingSink(), second);

        var ex = Record.Exception(() => log.Write(Entry()));

        Assert.Null(ex);
        Assert.Single(_sink.Records);
        Assert.Single(second.Records);
    }

    [Fact]
    public void Write_ThrowingSinkFirst_LaterSinksStillReceive()
    {
        var log = new AuditLog(_time, () => _scope, new AuditRateLimiter(), [new ThrowingSink(), _sink]);

        log.Write(Entry());

        Assert.Single(_sink.Records);
    }

    [Fact]
    public void Write_NoSinks_DoesNotThrow()
    {
        var log = new AuditLog(_time, () => _scope, new AuditRateLimiter(), []);

        Assert.Null(Record.Exception(() => log.Write(Entry())));
    }

    private static AuditEntry NetworkChanged(int generation) =>
        new(AuditEventId.NetworkOrVpnChanged, AuditSeverity.Information, "NETWORK_CHANGED", "CORR" + generation,
            new Dictionary<string, string> { ["networkGeneration"] = generation.ToString(System.Globalization.CultureInfo.InvariantCulture) }, "net");

    [Fact]
    public void Write_BurstThenSilence_LatestSuppressedRecordIsWrittenAtTheWindowEnd()
    {
        // Without this the final network state of a burst never reaches any sink when no later change follows.
        var log = Create();
        var start = _time.GetUtcNow();
        log.Write(NetworkChanged(1));
        _time.Advance(TimeSpan.FromSeconds(5));
        log.Write(NetworkChanged(2));
        _time.Advance(TimeSpan.FromSeconds(5));
        log.Write(NetworkChanged(3));
        var lastSeen = _time.GetUtcNow();
        _scope = new AuditScope("policy-1", 8, "Blocked");
        Assert.Single(_sink.Records);

        _time.Advance(TimeSpan.FromSeconds(49));
        Assert.Single(_sink.Records);
        _time.Advance(TimeSpan.FromSeconds(1));

        Assert.Equal(2, _sink.Records.Count);
        var flushed = _sink.Records[1];
        Assert.Equal("3", flushed.Context["networkGeneration"]);
        Assert.Equal("CORR3", flushed.CorrelationId);
        Assert.Equal(lastSeen, flushed.Utc);
        Assert.Equal(start + TimeSpan.FromSeconds(60), _time.GetUtcNow());
        Assert.Equal(1, flushed.Suppressed);
        Assert.Equal(2, flushed.Sequence);
        Assert.Equal(7, flushed.PolicyRevision);
        Assert.Equal("Monitoring", flushed.State);
    }

    [Fact]
    public void Write_SingleRecordWithoutRepeats_NothingIsFlushedLater()
    {
        var log = Create();
        log.Write(NetworkChanged(1));

        _time.Advance(TimeSpan.FromMinutes(5));

        Assert.Single(_sink.Records);
    }

    [Fact]
    public void Dispose_PendingFlush_IsCancelled()
    {
        var log = Create();
        log.Write(NetworkChanged(1));
        log.Write(NetworkChanged(2));

        log.Dispose();
        _time.Advance(TimeSpan.FromMinutes(1));

        Assert.Single(_sink.Records);
    }

    [Fact]
    public void Write_RepetitiveEvents_SuppressedThenLatestWrittenAtWindowEndWithTheOthersCounted()
    {
        var log = Create();
        var entry = Entry(code: "ROUTE_CONFLICT", rateKey: "ex-1") with { EventId = AuditEventId.ConflictSuspended };

        log.Write(entry);
        log.Write(entry);
        log.Write(entry);
        Assert.Single(_sink.Records);

        // window end: the latest suppressed entry is written, the other one is counted
        _time.Advance(TimeSpan.FromMinutes(15));
        Assert.Equal(2, _sink.Records.Count);
        Assert.Equal(0, _sink.Records[0].Suppressed);
        Assert.Equal(1, _sink.Records[1].Suppressed);
        Assert.Equal([1L, 2L], _sink.Records.Select(r => r.Sequence));

        // the flushed record opened a new window: at most one record per window still holds
        log.Write(entry);
        Assert.Equal(2, _sink.Records.Count);
        _time.Advance(TimeSpan.FromMinutes(15));
        Assert.Equal(3, _sink.Records.Count);
        Assert.Equal(0, _sink.Records[2].Suppressed);
    }

    [Fact]
    public void Write_ContextUnknownKeyDropped_PercentNulStripped_IpMasked()
    {
        var ctx = new Dictionary<string, string>
        {
            ["reason"] = "dns 10.20.30.40 %n\0",
            ["secretStuff"] = "x",
        };

        Create().Write(Entry(ctx: ctx));

        var context = Assert.Single(_sink.Records).Context;
        Assert.DoesNotContain("secretStuff", context.Keys);
        Assert.Equal("dns 10.20.x.x n", context["reason"]);
    }

    [Fact]
    public void Write_ContextOver8KiB_Capped()
    {
        var big = new string('a', 20_000);
        var ctx = new Dictionary<string, string> { ["errors"] = big, ["reason"] = big };

        Create().Write(Entry(ctx: ctx));

        var context = Assert.Single(_sink.Records).Context;
        Assert.True(context.Sum(kv => kv.Key.Length + kv.Value.Length) <= AuditContextPolicy.MaxContextChars);
    }

    [Fact]
    public void Write_ConcurrentWriters_SequencesUniqueAndOrdered()
    {
        var log = Create();

        Parallel.For(0, 200, _ => log.Write(Entry()));

        Assert.Equal(Enumerable.Range(1, 200).Select(i => (long)i), _sink.Records.Select(r => r.Sequence));
    }

    private sealed class CapturingSink : IAuditSink
    {
        public List<AuditRecord> Records { get; } = [];

        public void Write(AuditRecord record) => Records.Add(record);
    }

    private sealed class ThrowingSink : IAuditSink
    {
        public void Write(AuditRecord record) => throw new InvalidOperationException("sink failed");
    }
}
