using Ntm.Contracts;
using Ntm.Service.Audit;
using Ntm.Service.Ipc;

namespace Ntm.Service.Tests.Audit;

public class IpcAuditAdapterTests
{
    private const string Sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";

    public static TheoryData<IpcAuditKind, int?, string, string> Mapping => new()
    {
        { IpcAuditKind.AccessDenied, 1600, "Warning", "IPC_ACCESS_DENIED" },
        { IpcAuditKind.ListenerSquatted, 1600, "Warning", "IPC_LISTENER_SQUATTED" },
        { IpcAuditKind.RateLimited, null, "Warning", "IPC_RATE_LIMITED" },
        { IpcAuditKind.BadRequest, null, "Warning", "IPC_INVALID_REQUEST" },
        { IpcAuditKind.ListenerFault, null, "Error", "IPC_LISTENER_FAULT" },
        { IpcAuditKind.HandlerFault, null, "Error", "IPC_HANDLER_FAULT" },
    };

    [Theory]
    [MemberData(nameof(Mapping))]
    public void Record_EachKind_MapsEventIdSeverityAndCode(
        IpcAuditKind kind, int? eventId, string severity, string code)
    {
        var log = new RecordingAuditLog();

        new IpcAuditAdapter(log).Record(new IpcAuditEvent(kind, null, null, Sid, 1, 4242));

        var entry = Assert.Single(log.Entries);
        Assert.Equal(eventId, (int?)entry.EventId);
        Assert.Equal(severity, entry.Severity.ToString());
        Assert.Equal(code, entry.Code);
        Assert.Equal(12, entry.CorrelationId.Length);
    }

    [Fact]
    public void Record_EveryIpcAuditKind_WritesOneEntryWithDistinctCode()
    {
        var log = new RecordingAuditLog();
        var adapter = new IpcAuditAdapter(log);

        foreach (var kind in Enum.GetValues<IpcAuditKind>())
        {
            adapter.Record(new IpcAuditEvent(kind, null, null, Sid, 1, 1));
        }

        Assert.Equal(Enum.GetValues<IpcAuditKind>().Length, log.Entries.Select(e => e.Code).Distinct().Count());
    }

    [Fact]
    public void Record_AllFields_WritesContextKeys()
    {
        var log = new RecordingAuditLog();

        new IpcAuditAdapter(log).Record(new IpcAuditEvent(
            IpcAuditKind.AccessDenied, IpcErrorCode.AccessDenied, IpcOperation.ReloadPolicy, Sid, 3, 4242));

        var context = Assert.Single(log.Entries).Context;
        Assert.NotNull(context);
        Assert.Equal("ReloadPolicy", context["operation"]);
        Assert.Equal("3", context["sessionId"]);
        Assert.Equal("4242", context["clientPid"]);
        Assert.Equal(Sid, context["callerSid"]);
        Assert.Equal("ACCESS_DENIED", context["reason"]);
    }

    [Fact]
    public void Record_MissingFields_OmitsTheirContextKeys()
    {
        var log = new RecordingAuditLog();

        new IpcAuditAdapter(log).Record(new IpcAuditEvent(IpcAuditKind.BadRequest, null, null, null, null, null));

        var entry = Assert.Single(log.Entries);
        Assert.Empty(entry.Context ?? new Dictionary<string, string>());
    }

    [Fact]
    public void Record_UnknownOperation_OmitsOperationKey()
    {
        var log = new RecordingAuditLog();

        new IpcAuditAdapter(log).Record(new IpcAuditEvent(
            IpcAuditKind.BadRequest, IpcErrorCode.UnknownOperation, IpcOperation.Unknown, Sid, 1, 7));

        var context = Assert.Single(log.Entries).Context;
        Assert.NotNull(context);
        Assert.False(context.ContainsKey("operation"));
        Assert.Equal("UNKNOWN_OPERATION", context["reason"]);
    }

    [Fact]
    public void Record_CallerSid_OnlyInCallerSidKeyAndRateKey()
    {
        var log = new RecordingAuditLog();

        new IpcAuditAdapter(log).Record(new IpcAuditEvent(
            IpcAuditKind.AccessDenied, IpcErrorCode.AccessDenied, IpcOperation.GetStatus, Sid, 1, 9));

        var entry = Assert.Single(log.Entries);
        Assert.NotNull(entry.Context);
        Assert.Equal(["callerSid"], entry.Context.Where(p => p.Value.Contains(Sid, StringComparison.Ordinal)).Select(p => p.Key));
        Assert.DoesNotContain(Sid, entry.Code, StringComparison.Ordinal);
    }

    [Fact]
    public void Record_RateKey_IsKindPlusSid()
    {
        var log = new RecordingAuditLog();
        var adapter = new IpcAuditAdapter(log);

        adapter.Record(new IpcAuditEvent(IpcAuditKind.AccessDenied, null, null, Sid, 1, 1));
        adapter.Record(new IpcAuditEvent(IpcAuditKind.AccessDenied, null, null, Sid, 2, 2));
        adapter.Record(new IpcAuditEvent(IpcAuditKind.RateLimited, null, null, Sid, 1, 1));
        adapter.Record(new IpcAuditEvent(IpcAuditKind.AccessDenied, null, null, "S-1-5-18", 1, 1));
        adapter.Record(new IpcAuditEvent(IpcAuditKind.AccessDenied, null, null, null, 1, 1));

        Assert.Equal(log.Entries[0].RateKey, log.Entries[1].RateKey);
        Assert.NotEqual(log.Entries[0].RateKey, log.Entries[2].RateKey);
        Assert.NotEqual(log.Entries[0].RateKey, log.Entries[3].RateKey);
        Assert.NotEqual(log.Entries[0].RateKey, log.Entries[4].RateKey);
        Assert.All(log.Entries, e => Assert.False(string.IsNullOrEmpty(e.RateKey)));
    }

    [Fact]
    public void ListenerSquatted_Initially_False()
    {
        Assert.False(new IpcAuditAdapter(new RecordingAuditLog()).ListenerSquatted);
    }

    [Fact]
    public void Record_ListenerSquatted_SetsFlagAndStaysSet()
    {
        var adapter = new IpcAuditAdapter(new RecordingAuditLog());

        adapter.Record(new IpcAuditEvent(IpcAuditKind.ListenerSquatted, null, null, null, null, null));
        adapter.Record(new IpcAuditEvent(IpcAuditKind.AccessDenied, null, null, Sid, 1, 1));

        Assert.True(adapter.ListenerSquatted);
    }

    [Theory]
    [InlineData(IpcAuditKind.AccessDenied)]
    [InlineData(IpcAuditKind.RateLimited)]
    [InlineData(IpcAuditKind.BadRequest)]
    [InlineData(IpcAuditKind.ListenerFault)]
    [InlineData(IpcAuditKind.HandlerFault)]
    public void Record_OtherKinds_DoNotSetFlag(IpcAuditKind kind)
    {
        var adapter = new IpcAuditAdapter(new RecordingAuditLog());

        adapter.Record(new IpcAuditEvent(kind, null, null, Sid, 1, 1));

        Assert.False(adapter.ListenerSquatted);
    }

    [Fact]
    public void Record_ListenerSquatted_SetsFlagEvenWhenLogThrows()
    {
        var adapter = new IpcAuditAdapter(new ThrowingAuditLog());

        var ex = Record.Exception(() => adapter.Record(
            new IpcAuditEvent(IpcAuditKind.ListenerSquatted, null, null, null, null, null)));

        Assert.Null(ex);
        Assert.True(adapter.ListenerSquatted);
    }

    [Fact]
    public void Record_LogThrows_DoesNotThrow()
    {
        var adapter = new IpcAuditAdapter(new ThrowingAuditLog());

        var ex = Record.Exception(() => adapter.Record(
            new IpcAuditEvent(IpcAuditKind.AccessDenied, IpcErrorCode.AccessDenied, IpcOperation.GetStatus, Sid, 1, 1)));

        Assert.Null(ex);
    }

    [Fact]
    public void Record_UndefinedEnumValues_DoNotThrow()
    {
        var log = new RecordingAuditLog();
        var adapter = new IpcAuditAdapter(log);

        var ex = Record.Exception(() => adapter.Record(
            new IpcAuditEvent((IpcAuditKind)99, (IpcErrorCode)99, (IpcOperation)99, Sid, 1, 1)));

        Assert.Null(ex);
        var entry = Assert.Single(log.Entries);
        Assert.NotNull(entry.Context);
        Assert.False(entry.Context.ContainsKey("operation"));
        Assert.False(entry.Context.ContainsKey("reason"));
    }

    [Fact]
    public void Record_NullEvent_DoesNotThrowAndWritesNothing()
    {
        var log = new RecordingAuditLog();

        var ex = Record.Exception(() => new IpcAuditAdapter(log).Record(null!));

        Assert.Null(ex);
        Assert.Empty(log.Entries);
    }

    [Fact]
    public void Constructor_NullLog_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new IpcAuditAdapter(null!));
    }

    private sealed class RecordingAuditLog : IAuditLog
    {
        public List<AuditEntry> Entries { get; } = [];

        public void Write(AuditEntry entry) => Entries.Add(entry);
    }

    private sealed class ThrowingAuditLog : IAuditLog
    {
        public void Write(AuditEntry entry) => throw new InvalidOperationException("log failed");
    }
}
