using Microsoft.Extensions.Time.Testing;
using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Core.Policy;
using Ntm.Service.Audit;
using Ntm.Service.Handling;
using Ntm.Service.Hosting;
using Ntm.Service.Ipc;
using Ntm.Service.Orchestration;
using Ntm.Service.Probes;
using Ntm.Service.Snapshots;
using Ntm.Service.Tests.Builders;
using Ntm.Service.Tests.Fakes;

namespace Ntm.Service.Tests.Handling;

public class IpcRequestHandlerTests
{
    internal static readonly DateTimeOffset Now = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
    internal static readonly IpcCaller User = new("S-1-5-21-111-222-333-1001", 1, false, 4242);
    internal static readonly IpcCaller Admin = new("S-1-5-21-111-222-333-500", 1, true, 4343);

    [Fact]
    public async Task GetStatus_Monitoring_MapsTheCachedStatus()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring() with { Code = Core.Codes.NtmStatusCode.NoApproval });

        var dto = await rig.Handler.GetStatusAsync(User, TestContext.Current.CancellationToken);

        Assert.Equal(ServiceState.Monitoring, dto.ServiceState);
        Assert.Equal(Contracts.Dto.NtmStatusCode.NoApproval, dto.Code);
        Assert.Equal(Now, dto.GeneratedUtc);
        Assert.Equal(AgentVersion.Value, dto.AgentVersion);
    }

    [Fact]
    public async Task GetSnapshotSummary_WithSnapshot_ReturnsMaskedInterfaces()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        rig.Snapshots.Update(new SnapshotBuilder().Build(), Core.Vpn.VpnState.Disconnected);

        var dto = await rig.Handler.GetSnapshotSummaryAsync(User, TestContext.Current.CancellationToken);

        Assert.NotEmpty(dto.Interfaces);
        Assert.DoesNotContain(dto.Interfaces.SelectMany(i => i.Addresses), a => a.Contains(SnapshotBuilder.PhysicalAddress, StringComparison.Ordinal));
    }

    [Fact]
    public async Task GetSnapshotSummary_NoSnapshotYet_IsUnavailable()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());

        var ex = await Assert.ThrowsAsync<IpcRequestException>(
            async () => await rig.Handler.GetSnapshotSummaryAsync(User, TestContext.Current.CancellationToken));

        Assert.Equal(IpcErrorCode.Unavailable, ex.Code);
    }

    [Fact]
    public async Task GetStatus_UnreachableExpectedProbeRefused_IsPassedNotFailed()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring() with
        {
            Policy = new PolicySummary(
                "ntm-x-pilot", 7, PolicyMode.DiagnosticsOnly, false, null, true, [],
                [new ProbeRef("probe-y", ProbeProtocol.Tcp, Core.Inventory.ExecutionContextKind.Service, PrefixOwner.Y, ProbeExpectation.Unreachable, false)],
                []),
            LastDiagnostics = new DiagnosticsSummary(
                "run-1", Now, Now,
                [new Core.Probes.ProbeResult("probe-y", Core.Inventory.ExecutionContextKind.Service, Core.Probes.ProbeOutcome.TcpRefused, null, null, TimeSpan.FromMilliseconds(20), Now)],
                false),
        });

        var dto = await rig.Handler.GetStatusAsync(User, TestContext.Current.CancellationToken);

        Assert.Equal(ProbeOutcome.Passed, Assert.Single(dto.LastDiagnostics!.Results).Outcome);
        Assert.Equal(HealthState.Reachable, dto.ServiceYHealth);
    }

    [Fact]
    public async Task GetStatus_ViaProxyProbePassed_MakesTheProxyReachable()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring() with
        {
            Browser = Core.Browser.BrowserCheck.Ok,
            Policy = new PolicySummary(
                "ntm-x-pilot", 7, PolicyMode.DiagnosticsOnly, false, null, true, [],
                [new ProbeRef("probe-x", ProbeProtocol.Https, Core.Inventory.ExecutionContextKind.Service, PrefixOwner.X, ProbeExpectation.Reachable, true)],
                []),
            LastDiagnostics = new DiagnosticsSummary(
                "run-1", Now, Now,
                [new Core.Probes.ProbeResult("probe-x", Core.Inventory.ExecutionContextKind.Service, Core.Probes.ProbeOutcome.ProbeOk, 200, null, TimeSpan.FromMilliseconds(20), Now)],
                false),
        });

        var dto = await rig.Handler.GetStatusAsync(User, TestContext.Current.CancellationToken);

        Assert.Equal(ProxyState.Reachable, dto.Proxy);
    }

    [Fact]
    public async Task GetSnapshotSummary_VpnCandidatesOfTheAssessment_AreFlagged()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring() with
        {
            Vpn = new Core.Vpn.VpnAssessment(Core.Vpn.VpnState.Connected, Core.Vpn.Confidence.High, [], [SnapshotBuilder.VpnId]),
        });
        rig.Snapshots.Update(new SnapshotBuilder().Build(), Core.Vpn.VpnState.Connected);

        var dto = await rig.Handler.GetSnapshotSummaryAsync(User, TestContext.Current.CancellationToken);

        Assert.Equal([false, true], dto.Interfaces.Select(i => i.IsVpnCandidate));
    }

    [Fact]
    public async Task ExportDiagnosticReport_FlagsTheVpnCandidatesInTheSnapshot()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring() with
        {
            Vpn = new Core.Vpn.VpnAssessment(Core.Vpn.VpnState.Connected, Core.Vpn.Confidence.High, [], [SnapshotBuilder.VpnId]),
        });
        rig.Snapshots.Update(new SnapshotBuilder().Build(), Core.Vpn.VpnState.Connected);

        var report = await rig.Handler.ExportDiagnosticReportAsync(User, TestContext.Current.CancellationToken);

        Assert.Equal([false, true], report.Snapshot!.Interfaces.Select(i => i.IsVpnCandidate));
    }

    [Fact]
    public async Task RunApprovedDiagnostics_KnownProbe_IsAcceptedAndAudited()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());

        var dto = await rig.Handler.RunApprovedDiagnosticsAsync(User, [PolicyJsonBuilder.ProbeXId], TestContext.Current.CancellationToken);

        Assert.False(string.IsNullOrEmpty(dto.RunId));
        Assert.False(dto.JoinedRunningRun);
        Assert.Equal([PolicyJsonBuilder.ProbeXId], dto.ProbeIds);
        var entry = Assert.Single(rig.Audit.Entries, e => e.Code == "DIAGNOSTICS_STARTED");
        Assert.Null(entry.EventId);
        Assert.Equal(dto.RunId, entry.Context!["runId"]);
    }

    [Fact]
    public async Task RunApprovedDiagnostics_UnknownProbeId_IsBadRequest()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());

        var ex = await Assert.ThrowsAsync<IpcRequestException>(
            async () => await rig.Handler.RunApprovedDiagnosticsAsync(User, ["not-a-probe"], TestContext.Current.CancellationToken));

        Assert.Equal(IpcErrorCode.BadRequest, ex.Code);
        Assert.Empty(rig.Runner.Calls);
    }

    [Fact]
    public async Task RunApprovedDiagnostics_SecondRunInsideTheWindow_IsRateLimitedWithRetryAfter()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        await rig.Handler.RunApprovedDiagnosticsAsync(User, null, TestContext.Current.CancellationToken);

        // The first run ends asynchronously; until then a request joins it instead of being limited.
        IpcRequestException? limited = null;
        for (var attempt = 0; attempt < 100 && limited is null; attempt++)
        {
            try
            {
                await rig.Handler.RunApprovedDiagnosticsAsync(User, null, TestContext.Current.CancellationToken);
                await Task.Delay(20, TestContext.Current.CancellationToken);
            }
            catch (IpcRequestException ex)
            {
                limited = ex;
            }
        }

        Assert.NotNull(limited);
        Assert.Equal(IpcErrorCode.RateLimited, limited.Code);
        Assert.Equal(TimeSpan.FromSeconds(30), limited.RetryAfter);
    }

    [Fact]
    public async Task GetRecentEvents_ReturnsNewestFirstWithCursor()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        for (var i = 1; i <= 5; i++)
        {
            rig.Ring.Write(Rig.Record(i));
        }

        var page = await rig.Handler.GetRecentEventsAsync(User, null, 2, TestContext.Current.CancellationToken);

        Assert.Equal([5L, 4L], page.Items.Select(e => e.Sequence));
        Assert.Equal(4L, page.NextCursor);
        var next = await rig.Handler.GetRecentEventsAsync(User, page.NextCursor, 10, TestContext.Current.CancellationToken);
        Assert.Equal([3L, 2L, 1L], next.Items.Select(e => e.Sequence));
        Assert.Null(next.NextCursor);
    }

    [Fact]
    public async Task ExportDiagnosticReport_ReturnsStatusSnapshotAndEvents_AndAuditsToJsonlOnly()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        rig.Snapshots.Update(new SnapshotBuilder().Build(), Core.Vpn.VpnState.Disconnected);
        rig.Ring.Write(Rig.Record(1));

        var report = await rig.Handler.ExportDiagnosticReportAsync(User, TestContext.Current.CancellationToken);

        Assert.Equal(Now, report.GeneratedUtc);
        Assert.Equal(ServiceState.Monitoring, report.Status.ServiceState);
        Assert.NotNull(report.Snapshot);
        Assert.Single(report.RecentEvents);
        Assert.False(report.Truncated);
        var entry = Assert.Single(rig.Audit.Entries, e => e.Code == "REPORT_EXPORTED");
        Assert.Null(entry.EventId);
    }

    [Fact]
    public async Task ExportDiagnosticReport_WithoutSnapshot_StillSucceeds()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());

        var report = await rig.Handler.ExportDiagnosticReportAsync(User, TestContext.Current.CancellationToken);

        Assert.Null(report.Snapshot);
    }

    [Fact]
    public async Task ReloadPolicy_NonAdmin_IsDeniedAndAuditedAs1600WithoutTouchingTheInbox()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());

        var ex = await Assert.ThrowsAsync<IpcRequestException>(
            async () => await rig.Handler.ReloadPolicyAsync(User, TestContext.Current.CancellationToken));

        Assert.Equal(IpcErrorCode.AccessDenied, ex.Code);
        var entry = Assert.Single(rig.Audit.Entries);
        Assert.Equal(AuditEventId.IpcAccessDenied, entry.EventId);
        Assert.Equal("ACCESS_DENIED", entry.Context!["reason"]);
        using var probe = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await rig.Inbox.WaitAsync(probe.Token));
    }

    [Fact]
    public async Task ReloadPolicy_Admin_ReturnsTheOutcomeTheOrchestratorPublishes()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());

        var pending = rig.Handler.ReloadPolicyAsync(Admin, TestContext.Current.CancellationToken).AsTask();
        var batch = await rig.Inbox.WaitAsync(TestContext.Current.CancellationToken);
        Assert.True(batch.Kinds.HasFlag(TriggerKind.PolicyReload));
        Assert.Single(batch.ReloadWaiters).TrySetResult(new PolicyReloadOutcome(true, "ntm-x-pilot", 7, Core.Codes.NtmStatusCode.Ok));
        var result = await pending;

        Assert.True(result.Accepted);
        Assert.Equal(Contracts.Dto.NtmStatusCode.Ok, result.Code);
        Assert.Equal(7, result.PolicyRevision);
    }

    [Fact]
    public async Task ReloadPolicy_RejectedByTheOrchestrator_ReportsNotAcceptedWithTheCode()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());

        var pending = rig.Handler.ReloadPolicyAsync(Admin, TestContext.Current.CancellationToken).AsTask();
        var batch = await rig.Inbox.WaitAsync(TestContext.Current.CancellationToken);
        Assert.Single(batch.ReloadWaiters).TrySetResult(new PolicyReloadOutcome(false, null, null, Core.Codes.NtmStatusCode.PolicyInvalid));
        var result = await pending;

        Assert.False(result.Accepted);
        Assert.Equal(Contracts.Dto.NtmStatusCode.PolicyInvalid, result.Code);
        Assert.Null(result.PolicyRevision);
    }

    [Fact]
    public async Task ReloadPolicy_NoAnswerWithinTheReplyTimeout_IsTimeout()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());

        var pending = rig.Handler.ReloadPolicyAsync(Admin, TestContext.Current.CancellationToken).AsTask();
        await rig.Inbox.WaitAsync(TestContext.Current.CancellationToken);
        rig.Time.Advance(TimeSpan.FromSeconds(4));

        var ex = await Assert.ThrowsAsync<IpcRequestException>(async () => await pending);
        Assert.Equal(IpcErrorCode.Timeout, ex.Code);
    }

    [Fact]
    public async Task ReloadPolicy_CallerCancels_PropagatesCancellation()
    {
        await using var rig = new Rig();
        rig.Status.Publish(Rig.Monitoring());
        using var cts = new CancellationTokenSource();

        var pending = rig.Handler.ReloadPolicyAsync(Admin, cts.Token).AsTask();
        await rig.Inbox.WaitAsync(TestContext.Current.CancellationToken);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await pending);
    }

    [Fact]
    public async Task EveryOperation_WhileStarting_IsUnavailable()
    {
        await using var rig = new Rig();
        var ct = TestContext.Current.CancellationToken;
        Func<Task>[] calls =
        [
            async () => await rig.Handler.GetStatusAsync(Admin, ct),
            async () => await rig.Handler.GetSnapshotSummaryAsync(Admin, ct),
            async () => await rig.Handler.RunApprovedDiagnosticsAsync(Admin, null, ct),
            async () => await rig.Handler.GetRecentEventsAsync(Admin, null, 10, ct),
            async () => await rig.Handler.ExportDiagnosticReportAsync(Admin, ct),
            async () => await rig.Handler.ReloadPolicyAsync(Admin, ct),
        ];

        foreach (var call in calls)
        {
            var ex = await Assert.ThrowsAsync<IpcRequestException>(call);
            Assert.Equal(IpcErrorCode.Unavailable, ex.Code);
        }

        Assert.Empty(rig.Audit.Entries);
    }

    // The handler and every store it reads, with a policy that approves probe-x and probe-y.
    internal sealed class Rig : IAsyncDisposable
    {
        public Rig()
        {
            Time = new FakeTimeProvider(Now);
            Runner = new FakeProbeRunner(Time);
            Scheduler = new ProbeScheduler(Runner, new ProbeResultStore(), new ManualProbeGate(Time, TimeSpan.FromSeconds(30)), Audit, Time, Options);
            var parsed = PolicyParser.Parse(PolicyJsonBuilder.Active(Now));
            Scheduler.SetPolicy(PolicyValidator.Validate(parsed.Document!, parsed.ContentSha256, null, Now).Policy);
            Handler = new IpcRequestHandler(Status, Snapshots, Scheduler, Ring, Inbox, Audit, Time, Options);
        }

        public FakeTimeProvider Time { get; }

        public FakeProbeRunner Runner { get; }

        public ServiceOptions Options { get; } = new();

        public ServiceStatusStore Status { get; } = new(ServiceStatus.Starting(Now));

        public SnapshotStore Snapshots { get; } = new();

        public RecentEventsRing Ring { get; } = new(500);

        public TriggerInbox Inbox { get; } = new();

        public RecordingAuditLog Audit { get; } = new();

        public ProbeScheduler Scheduler { get; }

        public IpcRequestHandler Handler { get; }

        public static ServiceStatus Monitoring() => ServiceStatus.Starting(Now) with { State = Core.State.ServiceState.Monitoring };

        public static AuditRecord Record(long sequence) => new(
            sequence, Now.AddSeconds(sequence), 1100, AuditSeverity.Information, "NETWORK_CHANGED", "1.0.0", null, null, "CORR" + sequence, null,
            new Dictionary<string, string> { ["vpnState"] = "Connected" }, 0);

        public async ValueTask DisposeAsync()
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await Scheduler.StopAsync(cts.Token);
            Scheduler.Dispose();
        }
    }

    internal sealed class RecordingAuditLog : IAuditLog
    {
        private readonly Lock _gate = new();
        private readonly List<AuditEntry> _entries = [];

        public IReadOnlyList<AuditEntry> Entries
        {
            get
            {
                lock (_gate)
                {
                    return [.. _entries];
                }
            }
        }

        public void Write(AuditEntry entry)
        {
            lock (_gate)
            {
                _entries.Add(entry);
            }
        }
    }
}
