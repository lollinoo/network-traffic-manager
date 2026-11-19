using System.Text;
using Microsoft.Extensions.Time.Testing;
using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Ipc.SecurityTests.TestSupport;
using Ntm.Service.Ipc;

namespace Ntm.Ipc.SecurityTests.Unit;

public class IpcDispatcherTests
{
    private static readonly IpcCaller User = new("S-1-5-21-1-2-3-1001", 1, false, 4242);
    private static readonly IpcCaller Admin = new("S-1-5-21-1-2-3-500", 1, true, 4243);

    private readonly FakeTimeProvider _time = new();
    private readonly FakeIpcRequestHandler _handler = new();
    private readonly RecordingAuditSink _audit = new();

    [Theory]
    [InlineData(IpcOperation.GetStatus)]
    [InlineData(IpcOperation.GetSnapshotSummary)]
    [InlineData(IpcOperation.RunApprovedDiagnostics)]
    [InlineData(IpcOperation.GetRecentEvents)]
    [InlineData(IpcOperation.ExportDiagnosticReport)]
    [InlineData(IpcOperation.ReloadPolicy)]
    public async Task Dispatch_EveryOperation_CallsHandlerOnceAndReturnsOkWithData(IpcOperation operation)
    {
        var payload = await DispatchAsync(Request(operation), Admin);

        var call = Assert.Single(_handler.Calls);
        Assert.Equal(operation, call.Operation);
        Assert.Equal(Admin, call.Caller);
        Assert.Empty(_audit.Events);
        Assert.Contains("\"ok\":true", Encoding.UTF8.GetString(payload), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Dispatch_GetStatus_ReturnsHandlerStatusEchoingVersionAndRequestId()
    {
        var response = IpcJson.DeserializeResponse<StatusDto>(await DispatchAsync(Request(IpcOperation.GetStatus), User));

        Assert.Equal(IpcProtocol.Version, response.Version);
        Assert.Equal("req-1", response.RequestId);
        Assert.True(response.Ok);
        Assert.Null(response.Error);
        Assert.Equal(_handler.Status.ServiceState, response.Data!.ServiceState);
        Assert.Equal(_handler.Status.PolicyRevision, response.Data.PolicyRevision);
        Assert.Equal(_handler.Status.Code, response.Data.Code);
    }

    [Fact]
    public async Task Dispatch_RunApprovedDiagnostics_PassesProbeIds()
    {
        var request = Request(IpcOperation.RunApprovedDiagnostics) with { ProbeIds = ["dns-x", "https-y"] };

        var response = IpcJson.DeserializeResponse<DiagnosticsRunAcceptedDto>(await DispatchAsync(request, User));

        Assert.True(response.Ok);
        Assert.Equal(["dns-x", "https-y"], Assert.Single(_handler.Calls).ProbeIds);
        Assert.Equal(_handler.Accepted.RunId, response.Data!.RunId);
    }

    [Fact]
    public async Task Dispatch_GetRecentEvents_PassesCursorAndPageSize()
    {
        var request = Request(IpcOperation.GetRecentEvents) with { Cursor = 77, PageSize = 25 };

        await DispatchAsync(request, User);

        var call = Assert.Single(_handler.Calls);
        Assert.Equal(77, call.Cursor);
        Assert.Equal(25, call.PageSize);
    }

    [Fact]
    public async Task Dispatch_GetRecentEvents_WithoutPageSize_UsesDefaultPageSize()
    {
        await DispatchAsync(Request(IpcOperation.GetRecentEvents), User);

        var call = Assert.Single(_handler.Calls);
        Assert.Null(call.Cursor);
        Assert.Equal(IpcProtocol.DefaultPageSize, call.PageSize);
    }

    [Theory]
    [InlineData("{")]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("{\"version\":1,\"requestId\":\"a\"}")]
    [InlineData("{\"version\":1,\"requestId\":\"a\",\"operation\":3}")]
    [InlineData("{\"version\":1,\"requestId\":\"a\",\"operation\":\"GetStatus\"} trailing")]
    [InlineData("{\"version\":1,\"requestId\":\"a\",\"operation\":\"GetStatus\",\"operation\":\"GetStatus\"}")]
    [InlineData("{\"VERSION\":1,\"requestId\":\"a\",\"operation\":\"GetStatus\"}")]
    public async Task Dispatch_MalformedJson_BadRequestAuditedAndHandlerNotCalled(string json)
    {
        var response = IpcJson.DeserializeResponse<NoData>(await DispatchRawAsync(json, User));

        AssertError(response, IpcErrorCode.BadRequest);
        Assert.Null(response.RequestId);
        Assert.Empty(_handler.Calls);
        var audit = Assert.Single(_audit.Events);
        Assert.Equal(new IpcAuditEvent(IpcAuditKind.BadRequest, IpcErrorCode.BadRequest, null, User.UserSid, User.SessionId, User.ClientProcessIdForAudit), audit);
    }

    [Fact]
    public async Task Dispatch_Utf8Bom_BadRequest()
    {
        var bytes = new byte[] { 0xEF, 0xBB, 0xBF }.Concat(Encoding.UTF8.GetBytes("{\"version\":1,\"requestId\":\"a\",\"operation\":\"GetStatus\"}")).ToArray();

        var response = IpcJson.DeserializeResponse<NoData>(await new IpcDispatcher(_handler, NewLimiter(), _audit).DispatchAsync(bytes, User, TestContext.Current.CancellationToken));

        AssertError(response, IpcErrorCode.BadRequest);
        Assert.Empty(_handler.Calls);
    }

    [Theory]
    [InlineData("host", "\"evil.example\"")]
    [InlineData("path", "\"C:\\\\Windows\\\\win.ini\"")]
    [InlineData("url", "\"https://evil.example/\"")]
    [InlineData("userSid", "\"S-1-5-18\"")]
    [InlineData("isPolicyAdmin", "true")]
    public async Task Dispatch_UnknownMember_BadRequestAndHandlerNotCalled(string member, string value)
    {
        var json = $"{{\"version\":1,\"requestId\":\"a\",\"operation\":\"ReloadPolicy\",\"{member}\":{value}}}";

        var response = IpcJson.DeserializeResponse<NoData>(await DispatchRawAsync(json, User));

        AssertError(response, IpcErrorCode.BadRequest);
        Assert.Empty(_handler.Calls);
        Assert.Equal(IpcAuditKind.BadRequest, Assert.Single(_audit.Events).Kind);
    }

    [Theory]
    [InlineData("getstatus")]
    [InlineData("Shutdown")]
    [InlineData("")]
    public async Task Dispatch_UnknownOperation_UnknownOperationAuditedAndHandlerNotCalled(string operation)
    {
        var json = $"{{\"version\":1,\"requestId\":\"req-9\",\"operation\":\"{operation}\"}}";

        var response = IpcJson.DeserializeResponse<NoData>(await DispatchRawAsync(json, User));

        AssertError(response, IpcErrorCode.UnknownOperation);
        Assert.Equal("req-9", response.RequestId);
        Assert.Empty(_handler.Calls);
        var audit = Assert.Single(_audit.Events);
        Assert.Equal(IpcAuditKind.BadRequest, audit.Kind);
        Assert.Equal(IpcErrorCode.UnknownOperation, audit.Code);
        Assert.Null(audit.Operation);
    }

    [Fact]
    public async Task Dispatch_UnsupportedVersion_UnsupportedVersionAndHandlerNotCalled()
    {
        var json = "{\"version\":2,\"requestId\":\"req-9\",\"operation\":\"GetStatus\"}";

        var response = IpcJson.DeserializeResponse<NoData>(await DispatchRawAsync(json, User));

        AssertError(response, IpcErrorCode.UnsupportedVersion);
        Assert.Equal(IpcProtocol.Version, response.Version);
        Assert.Empty(_handler.Calls);
    }

    [Theory]
    [InlineData("has space")]
    [InlineData("new\\nline")]
    [InlineData("")]
    public async Task Dispatch_InvalidRequestId_NotEchoed(string requestId)
    {
        var json = $"{{\"version\":1,\"requestId\":\"{requestId}\",\"operation\":\"GetStatus\"}}";

        var response = IpcJson.DeserializeResponse<NoData>(await DispatchRawAsync(json, User));

        AssertError(response, IpcErrorCode.BadRequest);
        Assert.Null(response.RequestId);
        Assert.Empty(_handler.Calls);
    }

    [Fact]
    public async Task Dispatch_ParameterOnWrongOperation_BadRequest()
    {
        var request = Request(IpcOperation.GetStatus) with { Cursor = 5 };

        var response = IpcJson.DeserializeResponse<NoData>(await DispatchAsync(request, User));

        AssertError(response, IpcErrorCode.BadRequest);
        Assert.Empty(_handler.Calls);
        Assert.Equal(IpcOperation.GetStatus, Assert.Single(_audit.Events).Operation);
    }

    [Fact]
    public async Task Dispatch_ReloadPolicy_NonAdmin_AccessDeniedAuditedAndHandlerNotCalled()
    {
        var response = IpcJson.DeserializeResponse<NoData>(await DispatchAsync(Request(IpcOperation.ReloadPolicy), User));

        AssertError(response, IpcErrorCode.AccessDenied);
        Assert.Equal("req-1", response.RequestId);
        Assert.Empty(_handler.Calls);
        var audit = Assert.Single(_audit.Events);
        Assert.Equal(new IpcAuditEvent(IpcAuditKind.AccessDenied, IpcErrorCode.AccessDenied, IpcOperation.ReloadPolicy, User.UserSid, User.SessionId, User.ClientProcessIdForAudit), audit);
    }

    [Fact]
    public async Task Dispatch_ReloadPolicy_Admin_CallsHandler()
    {
        var response = IpcJson.DeserializeResponse<ReloadPolicyResultDto>(await DispatchAsync(Request(IpcOperation.ReloadPolicy), Admin));

        Assert.True(response.Ok);
        Assert.Equal(_handler.Reload, response.Data);
        Assert.Equal(IpcOperation.ReloadPolicy, Assert.Single(_handler.Calls).Operation);
        Assert.Empty(_audit.Events);
    }

    [Fact]
    public async Task Dispatch_NonAdminReloadPolicy_DoesNotConsumeReloadInterval()
    {
        var dispatcher = NewDispatcher();

        await dispatcher.DispatchAsync(Serialize(Request(IpcOperation.ReloadPolicy)), User, TestContext.Current.CancellationToken);
        var response = IpcJson.DeserializeResponse<ReloadPolicyResultDto>(
            await dispatcher.DispatchAsync(Serialize(Request(IpcOperation.ReloadPolicy)), Admin, TestContext.Current.CancellationToken));

        Assert.True(response.Ok);
    }

    [Fact]
    public async Task Dispatch_CallerComesFromToken_PayloadCannotSetIt()
    {
        var json = "{\"version\":1,\"requestId\":\"a\",\"operation\":\"GetStatus\",\"caller\":{\"userSid\":\"S-1-5-18\",\"isPolicyAdmin\":true}}";

        var spoofed = IpcJson.DeserializeResponse<NoData>(await DispatchRawAsync(json, User));
        await DispatchAsync(Request(IpcOperation.GetStatus), User);

        AssertError(spoofed, IpcErrorCode.BadRequest);
        Assert.Same(User, Assert.Single(_handler.Calls).Caller);
    }

    [Fact]
    public async Task Dispatch_BurstExhausted_RateLimitedWithRetryAfterAndAudited()
    {
        var dispatcher = new IpcDispatcher(_handler, new IpcRateLimiter(_time, new IpcRateLimits(RequestBurst: 1), 2), _audit);

        var first = IpcJson.DeserializeResponse<StatusDto>(await dispatcher.DispatchAsync(Serialize(Request(IpcOperation.GetStatus)), User, TestContext.Current.CancellationToken));
        var second = IpcJson.DeserializeResponse<NoData>(await dispatcher.DispatchAsync(Serialize(Request(IpcOperation.GetStatus)), User, TestContext.Current.CancellationToken));

        Assert.True(first.Ok);
        AssertError(second, IpcErrorCode.RateLimited);
        Assert.Equal(500, second.Error!.RetryAfterMs);
        Assert.Equal("req-1", second.RequestId);
        Assert.Single(_handler.Calls);
        var audit = Assert.Single(_audit.Events);
        Assert.Equal(new IpcAuditEvent(IpcAuditKind.RateLimited, IpcErrorCode.RateLimited, IpcOperation.GetStatus, User.UserSid, User.SessionId, User.ClientProcessIdForAudit), audit);
    }

    [Fact]
    public async Task Dispatch_DiagnosticsTwiceWithinInterval_RateLimitedThenAllowedAfterInterval()
    {
        var dispatcher = NewDispatcher();
        var bytes = Serialize(Request(IpcOperation.RunApprovedDiagnostics));

        var first = IpcJson.DeserializeResponse<DiagnosticsRunAcceptedDto>(await dispatcher.DispatchAsync(bytes, User, TestContext.Current.CancellationToken));
        var second = IpcJson.DeserializeResponse<NoData>(await dispatcher.DispatchAsync(bytes, User, TestContext.Current.CancellationToken));
        _time.Advance(TimeSpan.FromSeconds(30));
        var third = IpcJson.DeserializeResponse<DiagnosticsRunAcceptedDto>(await dispatcher.DispatchAsync(bytes, User, TestContext.Current.CancellationToken));

        Assert.True(first.Ok);
        AssertError(second, IpcErrorCode.RateLimited);
        Assert.Equal(30_000, second.Error!.RetryAfterMs);
        Assert.True(third.Ok);
        Assert.Equal(2, _handler.Calls.Count);
        Assert.Equal(IpcAuditKind.RateLimited, Assert.Single(_audit.Events).Kind);
    }

    [Fact]
    public async Task Dispatch_RateLimitIsPerSid()
    {
        var dispatcher = NewDispatcher();
        var bytes = Serialize(Request(IpcOperation.RunApprovedDiagnostics));

        await dispatcher.DispatchAsync(bytes, User, TestContext.Current.CancellationToken);
        var other = IpcJson.DeserializeResponse<DiagnosticsRunAcceptedDto>(await dispatcher.DispatchAsync(bytes, Admin, TestContext.Current.CancellationToken));

        Assert.True(other.Ok);
    }

    [Fact]
    public async Task Dispatch_HandlerRequestException_MapsCodeAndRetryAfter()
    {
        _handler.ThrowOn(IpcOperation.RunApprovedDiagnostics, new IpcRequestException(IpcErrorCode.RateLimited, TimeSpan.FromMilliseconds(1500.2)));

        var response = IpcJson.DeserializeResponse<NoData>(await DispatchAsync(Request(IpcOperation.RunApprovedDiagnostics), User));

        AssertError(response, IpcErrorCode.RateLimited);
        Assert.Equal(1501, response.Error!.RetryAfterMs);
        Assert.Empty(_audit.Events);
    }

    [Fact]
    public async Task Dispatch_HandlerRequestExceptionWithoutRetryAfter_OmitsRetryAfter()
    {
        _handler.ThrowOn(IpcOperation.GetStatus, new IpcRequestException(IpcErrorCode.Unavailable));

        var response = IpcJson.DeserializeResponse<NoData>(await DispatchAsync(Request(IpcOperation.GetStatus), User));

        AssertError(response, IpcErrorCode.Unavailable);
        Assert.Null(response.Error!.RetryAfterMs);
    }

    [Fact]
    public async Task Dispatch_HandlerThrows_InternalErrorWithoutMessageTextAndAudited()
    {
        _handler.ThrowOn(IpcOperation.GetStatus, new InvalidOperationException("secret C:\\Users\\bob\\key.pem 10.1.2.3"));

        var payload = await DispatchAsync(Request(IpcOperation.GetStatus), User);

        var response = IpcJson.DeserializeResponse<NoData>(payload);
        AssertError(response, IpcErrorCode.InternalError);
        var text = Encoding.UTF8.GetString(payload);
        Assert.DoesNotContain("secret", text, StringComparison.Ordinal);
        Assert.DoesNotContain("InvalidOperationException", text, StringComparison.Ordinal);
        Assert.DoesNotContain("10.1.2.3", text, StringComparison.Ordinal);
        var audit = Assert.Single(_audit.Events);
        Assert.Equal(new IpcAuditEvent(IpcAuditKind.HandlerFault, IpcErrorCode.InternalError, IpcOperation.GetStatus, User.UserSid, User.SessionId, User.ClientProcessIdForAudit), audit);
    }

    [Fact]
    public async Task Dispatch_HandlerExceedsDeadline_Timeout()
    {
        _handler.Gate = new TaskCompletionSource().Task;
        using var deadline = new CancellationTokenSource();
        var pending = NewDispatcher().DispatchAsync(Serialize(Request(IpcOperation.GetStatus)), User, deadline.Token).AsTask();
        await _handler.WaitForCallsAsync(1, TimeSpan.FromSeconds(10));

        await deadline.CancelAsync();
        var response = IpcJson.DeserializeResponse<NoData>(await pending);

        AssertError(response, IpcErrorCode.Timeout);
        Assert.Equal(1, _handler.CancelledCalls);
        Assert.Empty(_audit.Events);
    }

    [Fact]
    public async Task Dispatch_HandlerThrowsCancellationWithoutDeadline_InternalError()
    {
        _handler.ThrowOn(IpcOperation.GetStatus, new OperationCanceledException());

        var response = IpcJson.DeserializeResponse<NoData>(await DispatchAsync(Request(IpcOperation.GetStatus), User));

        AssertError(response, IpcErrorCode.InternalError);
        Assert.Equal(IpcAuditKind.HandlerFault, Assert.Single(_audit.Events).Kind);
    }

    [Fact]
    public async Task Dispatch_OversizedResponse_InternalErrorAndAudited()
    {
        _handler.Events = new EventsPageDto
        {
            Items =
            [
                new EventDto
                {
                    Sequence = 1,
                    TimestampUtc = DateTimeOffset.UnixEpoch,
                    EventId = 1000,
                    Severity = EventSeverity.Information,
                    Code = "BIG",
                    Message = new string('a', IpcProtocol.MaxResponseBytes + 1),
                },
            ],
        };

        var payload = await DispatchAsync(Request(IpcOperation.GetRecentEvents), User);

        Assert.True(payload.Length < IpcProtocol.MaxResponseBytes);
        AssertError(IpcJson.DeserializeResponse<NoData>(payload), IpcErrorCode.InternalError);
        Assert.Equal(IpcAuditKind.HandlerFault, Assert.Single(_audit.Events).Kind);
    }

    [Fact]
    public async Task Dispatch_HandlerReturnsUndefinedEnum_InternalErrorAndAudited()
    {
        _handler.Status = _handler.Status with { ServiceState = (ServiceState)99 };

        var response = IpcJson.DeserializeResponse<NoData>(await DispatchAsync(Request(IpcOperation.GetStatus), User));

        AssertError(response, IpcErrorCode.InternalError);
        Assert.Equal(IpcAuditKind.HandlerFault, Assert.Single(_audit.Events).Kind);
    }

    [Fact]
    public async Task Dispatch_ErrorResponse_HasNoDataMember()
    {
        var payload = await DispatchAsync(Request(IpcOperation.ReloadPolicy), User);

        Assert.DoesNotContain("\"data\"", Encoding.UTF8.GetString(payload), StringComparison.Ordinal);
    }

    private static IpcRequest Request(IpcOperation operation) =>
        new() { Version = IpcProtocol.Version, RequestId = "req-1", Operation = operation };

    private static byte[] Serialize(IpcRequest request) => IpcJson.SerializeRequest(request);

    private static void AssertError(IpcResponse<NoData> response, IpcErrorCode code)
    {
        Assert.False(response.Ok);
        Assert.Null(response.Data);
        Assert.Equal(code, response.Error?.Code);
    }

    private IpcRateLimiter NewLimiter() => new(_time, new IpcRateLimits(), 2);

    private IpcDispatcher NewDispatcher() => new(_handler, NewLimiter(), _audit);

    private ValueTask<byte[]> DispatchAsync(IpcRequest request, IpcCaller caller) =>
        NewDispatcher().DispatchAsync(Serialize(request), caller, TestContext.Current.CancellationToken);

    private ValueTask<byte[]> DispatchRawAsync(string json, IpcCaller caller) =>
        NewDispatcher().DispatchAsync(Encoding.UTF8.GetBytes(json), caller, TestContext.Current.CancellationToken);
}
