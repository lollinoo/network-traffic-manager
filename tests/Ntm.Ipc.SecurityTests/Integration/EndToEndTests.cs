using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Ipc.SecurityTests.TestSupport;
using Ntm.Service.Ipc;
using Ntm.Ui.Ipc;

namespace Ntm.Ipc.SecurityTests.Integration;

// FR-11 / M5: the real UI client and the real pipe server interoperate for the five user operations.
// The test-only InProcessServerVerifier stands in for the SCM check (the server runs in this process).
[Trait("Category", "Integration")]
public sealed class EndToEndTests
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);

    private static NtmPipeClient ClientFor(TestPipeServer server) =>
        new(server.PipeName, new InProcessServerVerifier(), Wait, Wait);

    // the wire form is the comparison key: records with list members compare by reference
    private static string Wire<TData>(TData data)
        where TData : class =>
        System.Text.Encoding.UTF8.GetString(IpcJson.SerializeResponse(
            new IpcResponse<TData> { Version = IpcProtocol.Version, RequestId = "x", Ok = true, Data = data }));

    private static StatusDto Status(long revision) => new()
    {
        ServiceState = ServiceState.AwaitingApproval,
        VpnState = VpnState.Connected,
        Mode = OperatingMode.DiagnosticsOnly,
        PolicyRevision = revision,
        Code = NtmStatusCode.Ok,
        VpnConfidence = Confidence.High,
        Anomalies = [NtmStatusCode.Ok],
    };

    private static EventsPageDto EventsPage() => new()
    {
        Items =
        [
            new EventDto
            {
                Sequence = 41,
                TimestampUtc = DateTimeOffset.UnixEpoch.AddMinutes(5),
                EventId = 1000,
                Severity = EventSeverity.Information,
                Code = "POLICY_ACCEPTED",
                Message = "Policy accepted.",
                CorrelationId = "c-41",
            },
        ],
        NextCursor = 41,
    };

    [Fact]
    public async Task GetStatusAsync_AgainstRealServer_ReturnsTheHandlerStatus()
    {
        var handler = new FakeIpcRequestHandler { Status = Status(7) };
        await using var server = await TestPipeServer.StartAsync(handler);

        var status = await ClientFor(server).GetStatusAsync(TestContext.Current.CancellationToken);

        Assert.Equal(Wire(handler.Status), Wire(status));
        var call = Assert.Single(handler.Calls);
        Assert.Equal(IpcOperation.GetStatus, call.Operation);
    }

    [Fact]
    public async Task GetSnapshotSummaryAsync_AgainstRealServer_ReturnsTheHandlerSnapshot()
    {
        var handler = new FakeIpcRequestHandler
        {
            Snapshot = new SnapshotSummaryDto
            {
                CapturedUtc = DateTimeOffset.UnixEpoch.AddHours(1),
                Ipv4RouteCount = 12,
                Ipv6RouteCount = 3,
                Interfaces =
                [
                    new InterfaceSummaryDto
                    {
                        DisplayName = "Ethernet",
                        Kind = InterfaceKind.Ethernet,
                        IsUp = true,
                        HasDefaultRoute = true,
                        Ipv4Metric = 25,
                        Addresses = ["10.0.0.x"],
                    },
                ],
            },
        };
        await using var server = await TestPipeServer.StartAsync(handler);

        var snapshot = await ClientFor(server).GetSnapshotSummaryAsync(TestContext.Current.CancellationToken);

        Assert.Equal(Wire(handler.Snapshot), Wire(snapshot));
        Assert.Equal(IpcOperation.GetSnapshotSummary, Assert.Single(handler.Calls).Operation);
    }

    [Fact]
    public async Task RunApprovedDiagnosticsAsync_AllProbes_ReturnsAcceptedRunId_AndForwardsNull()
    {
        var handler = new FakeIpcRequestHandler { Accepted = new DiagnosticsRunAcceptedDto { RunId = "run-42", JoinedRunningRun = false } };
        await using var server = await TestPipeServer.StartAsync(handler);

        var accepted = await ClientFor(server).RunApprovedDiagnosticsAsync(null, TestContext.Current.CancellationToken);

        Assert.Equal("run-42", accepted.RunId);
        Assert.False(accepted.JoinedRunningRun);
        var call = Assert.Single(handler.Calls);
        Assert.Equal(IpcOperation.RunApprovedDiagnostics, call.Operation);
        Assert.Null(call.ProbeIds);
    }

    [Fact]
    public async Task RunApprovedDiagnosticsAsync_SelectedProbes_ForwardsProbeIds_AndReportsJoin()
    {
        var handler = new FakeIpcRequestHandler
        {
            Accepted = new DiagnosticsRunAcceptedDto { RunId = "run-9", JoinedRunningRun = true, ProbeIds = ["dns_probe", "tcp-1"] },
        };
        await using var server = await TestPipeServer.StartAsync(handler);

        var accepted = await ClientFor(server).RunApprovedDiagnosticsAsync(["dns_probe", "tcp-1"], TestContext.Current.CancellationToken);

        Assert.Equal("run-9", accepted.RunId);
        Assert.True(accepted.JoinedRunningRun);
        Assert.Equal(["dns_probe", "tcp-1"], accepted.ProbeIds);
        Assert.Equal(["dns_probe", "tcp-1"], Assert.Single(handler.Calls).ProbeIds);
    }

    [Fact]
    public async Task GetRecentEventsAsync_ForwardsCursorAndPageSize_ReturnsThePage()
    {
        var handler = new FakeIpcRequestHandler { Events = EventsPage() };
        await using var server = await TestPipeServer.StartAsync(handler);

        var page = await ClientFor(server).GetRecentEventsAsync(42, 25, TestContext.Current.CancellationToken);

        Assert.Equal(Wire(handler.Events), Wire(page));
        var call = Assert.Single(handler.Calls);
        Assert.Equal(IpcOperation.GetRecentEvents, call.Operation);
        Assert.Equal(42, call.Cursor);
        Assert.Equal(25, call.PageSize);
    }

    [Fact]
    public async Task GetRecentEventsAsync_FirstPage_ForwardsNullCursor()
    {
        var handler = new FakeIpcRequestHandler();
        await using var server = await TestPipeServer.StartAsync(handler);

        var page = await ClientFor(server).GetRecentEventsAsync(null, 100, TestContext.Current.CancellationToken);

        Assert.Empty(page.Items);
        Assert.Null(page.NextCursor);
        var call = Assert.Single(handler.Calls);
        Assert.Null(call.Cursor);
        Assert.Equal(100, call.PageSize);
    }

    [Fact]
    public async Task ExportDiagnosticReportAsync_RoundTrip_EqualsTheHandlerReport()
    {
        var handler = new FakeIpcRequestHandler
        {
            Report = new DiagnosticReportDto
            {
                GeneratedUtc = DateTimeOffset.UnixEpoch.AddDays(1),
                Status = Status(3),
                Snapshot = new SnapshotSummaryDto { CapturedUtc = DateTimeOffset.UnixEpoch, Ipv4RouteCount = 4, Ipv6RouteCount = 1 },
                RecentEvents = EventsPage().Items,
                Truncated = true,
            },
        };
        await using var server = await TestPipeServer.StartAsync(handler);

        var report = await ClientFor(server).ExportDiagnosticReportAsync(TestContext.Current.CancellationToken);

        Assert.Equal(Wire(handler.Report), Wire(report));
        Assert.Equal(IpcJson.SerializeReport(handler.Report), IpcJson.SerializeReport(report));
        Assert.Equal(IpcOperation.ExportDiagnosticReport, Assert.Single(handler.Calls).Operation);
    }

    [Fact]
    public async Task AllFiveOperations_SequentialCallsOnOneServer_EachOnItsOwnConnection()
    {
        var handler = new FakeIpcRequestHandler();
        await using var server = await TestPipeServer.StartAsync(handler);
        var client = ClientFor(server);
        var ct = TestContext.Current.CancellationToken;

        await client.GetStatusAsync(ct);
        await client.GetSnapshotSummaryAsync(ct);
        await client.RunApprovedDiagnosticsAsync(null, ct);
        await client.GetRecentEventsAsync(null, 10, ct);
        await client.ExportDiagnosticReportAsync(ct);

        Assert.Equal(
            [
                IpcOperation.GetStatus,
                IpcOperation.GetSnapshotSummary,
                IpcOperation.RunApprovedDiagnostics,
                IpcOperation.GetRecentEvents,
                IpcOperation.ExportDiagnosticReport,
            ],
            handler.Calls.Select(c => c.Operation));
        Assert.DoesNotContain(handler.Calls, c => c.Operation == IpcOperation.ReloadPolicy);
    }

    [Fact]
    public async Task GetStatusAsync_ServerSeesTheCurrentUserAsCaller()
    {
        var handler = new FakeIpcRequestHandler();
        await using var server = await TestPipeServer.StartAsync(handler);

        await ClientFor(server).GetStatusAsync(TestContext.Current.CancellationToken);

        var caller = Assert.Single(handler.Calls).Caller;
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        Assert.Equal(identity.User!.Value, caller.UserSid);
    }

    [Theory]
    [InlineData(IpcErrorCode.BadRequest)]
    [InlineData(IpcErrorCode.Unavailable)]
    [InlineData(IpcErrorCode.RateLimited)]
    [InlineData(IpcErrorCode.InternalError)]
    public async Task GetStatusAsync_HandlerFailsWithCode_SurfacesServerErrorWithCode(IpcErrorCode code)
    {
        var handler = new FakeIpcRequestHandler();
        handler.ThrowOn(IpcOperation.GetStatus, new IpcRequestException(code));
        await using var server = await TestPipeServer.StartAsync(handler);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => ClientFor(server).GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.ServerError, ex.Failure);
        Assert.Equal(code, ex.ServerError);
        Assert.Null(ex.RetryAfter);
    }

    [Fact]
    public async Task RunApprovedDiagnosticsAsync_HandlerRateLimitedWithRetryAfter_SurfacesCodeAndRetryAfter()
    {
        var handler = new FakeIpcRequestHandler();
        handler.ThrowOn(IpcOperation.RunApprovedDiagnostics, new IpcRequestException(IpcErrorCode.RateLimited, TimeSpan.FromSeconds(30)));
        await using var server = await TestPipeServer.StartAsync(handler);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(
            () => ClientFor(server).RunApprovedDiagnosticsAsync(null, TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.ServerError, ex.Failure);
        Assert.Equal(IpcErrorCode.RateLimited, ex.ServerError);
        Assert.Equal(TimeSpan.FromSeconds(30), ex.RetryAfter);
    }

    [Fact]
    public async Task GetStatusAsync_HandlerBusyWithRetryAfter_SurfacesBusyFailure()
    {
        var handler = new FakeIpcRequestHandler();
        handler.ThrowOn(IpcOperation.GetStatus, new IpcRequestException(IpcErrorCode.Busy, TimeSpan.FromSeconds(2)));
        await using var server = await TestPipeServer.StartAsync(handler);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => ClientFor(server).GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.Busy, ex.Failure);
        Assert.Equal(IpcErrorCode.Busy, ex.ServerError);
        Assert.Equal(TimeSpan.FromSeconds(2), ex.RetryAfter);
    }

    [Fact]
    public async Task GetStatusAsync_HandlerThrowsArbitraryException_ClientSeesInternalErrorWithoutServerText()
    {
        var handler = new FakeIpcRequestHandler();
        handler.ThrowOn(IpcOperation.GetStatus, new InvalidOperationException("secret-detail C:\\private\\path"));
        await using var server = await TestPipeServer.StartAsync(handler);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => ClientFor(server).GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.ServerError, ex.Failure);
        Assert.Equal(IpcErrorCode.InternalError, ex.ServerError);
        Assert.DoesNotContain("secret-detail", ex.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task GetStatusAsync_ServerStopped_ThrowsNotRunning()
    {
        var server = await TestPipeServer.StartAsync();
        var name = server.PipeName;
        await server.DisposeAsync();
        var client = new NtmPipeClient(name, new InProcessServerVerifier(), TimeSpan.FromMilliseconds(400), Wait);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.Equal(NtmClientFailure.NotRunning, ex.Failure);
    }
}
