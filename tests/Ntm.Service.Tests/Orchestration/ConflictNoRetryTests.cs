using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Net;
using Ntm.Core.State;
using Ntm.Service.Orchestration;
using Ntm.Service.Tests.Builders;
using Ntm.Service.Tests.Fakes;
using Ntm.Service.Tests.Harness;

namespace Ntm.Service.Tests.Orchestration;

// T05 (SPEC 4.1): when the VPN or the OS removes or denies an agent route the service is Blocked and never writes again in that
// session, after a restart, or after a VPN reconnect; only a higher accepted policy revision lifts the latch.
public class ConflictNoRetryTests
{
    private static int Creates(ServiceHarness h) => h.Table.Calls.Count(c => c.Kind == RouteCallKind.Create);

    private static int Deletes(ServiceHarness h) => h.Table.Calls.Count(c => c.Kind == RouteCallKind.Delete);

    private static async Task<ServiceHarness> HealthyAsync()
    {
        var h = new ServiceHarness();
        h.UseActivePolicy();
        await h.StartStableAsync();
        Assert.Equal(ServiceState.Healthy, h.Status.State);
        return h;
    }

    // Disconnect, let the hysteresis confirm it, reconnect, confirm again.
    private static async Task ReconnectVpnAsync(ServiceHarness h)
    {
        h.UseVpnDisconnected();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);
        h.UseVpnConnected();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);
    }

    [Fact]
    public async Task ExternalRemoval_SeenOnceThenAgain_LatchesAndBlocksOnTheSecondObservation()
    {
        await using var h = await HealthyAsync();
        h.Table.SimulateExternalRemoval(PolicyJsonBuilder.RouteDestination);

        await h.NetworkChangedAsync();

        // One observation can be a transient capture: no latch yet, and the owned route is never re-added.
        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Null(h.Coordinator.Ledger.Latch);

        await h.NetworkChangedAsync();

        Assert.Equal(ServiceState.Blocked, h.Status.State);
        Assert.Equal(NtmStatusCode.RouteConflict, h.Status.Code);
        Assert.NotNull(h.Coordinator.Ledger.Latch);
        var conflict = Assert.Single(h.Events(1302));
        Assert.Equal("ROUTE_CONFLICT", conflict.Code);
        Assert.Equal(PolicyJsonBuilder.RouteExceptionId, conflict.Context["exceptionId"]);
        Assert.Equal(1, Creates(h));
        Assert.Equal(0, Deletes(h));
    }

    // A poll takes no capture, so it cannot observe the removal a second time: only distinct captures count towards the latch.
    [Fact]
    public async Task ExternalRemoval_SeenOnceThenNonCapturingBatches_NoLatchUntilTheNextRealObservation()
    {
        await using var h = await HealthyAsync();
        h.Table.SimulateExternalRemoval(PolicyJsonBuilder.RouteDestination);
        await h.NetworkChangedAsync();

        await h.PollAsync();
        await h.PollAsync();
        await h.PostAsync(TriggerKind.Expiry);

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Null(h.Coordinator.Ledger.Latch);
        Assert.Empty(h.Events(1302));

        await h.NetworkChangedAsync();

        Assert.Equal(ServiceState.Blocked, h.Status.State);
        Assert.Equal(NtmStatusCode.RouteConflict, h.Status.Code);
        Assert.Equal(1, Creates(h));
        Assert.Equal(0, Deletes(h));
    }

    // "Two consecutive observations" concern the routes owned now: once a rollback left nothing owned, the count starts over, so the
    // first removal of the route applied afterwards is only a first observation.
    [Fact]
    public async Task ExternalRemoval_SeenOnceThenRolledBackAndAppliedAgain_AnotherRemovalIsOnlyTheFirstObservation()
    {
        await using var h = await HealthyAsync();
        h.Table.SimulateExternalRemoval(PolicyJsonBuilder.RouteDestination);
        await h.NetworkChangedAsync();
        Assert.Equal(ServiceState.Healthy, h.Status.State);

        h.Admin.SetKillSwitch(true);
        await h.PollAsync();
        Assert.Equal(0, h.Status.OwnedRouteCount);
        h.Admin.SetKillSwitch(false);
        await h.PollAsync();
        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(2, Creates(h));

        h.Table.SimulateExternalRemoval(PolicyJsonBuilder.RouteDestination);
        await h.NetworkChangedAsync();

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Null(h.Coordinator.Ledger.Latch);
        Assert.Empty(h.Events(1302));
    }

    // Lead decision: the latch only forbids re-applying. Losing the VPN still removes the routes that are left, and the service
    // stays Blocked (the latch is still there) until a higher revision is accepted.
    [Fact]
    public async Task Latched_VpnLostWhileTheRouteIsStillOwned_RouteRolledBackAndStillBlocked()
    {
        await using var h = await HealthyAsync();
        await h.AdvanceAsync(TimeSpan.FromMinutes(5));
        await h.Coordinator.LatchConflictAsync(NtmStatusCode.RouteConflict, PolicyJsonBuilder.PolicyId, 1, TestContext.Current.CancellationToken);
        await h.PollAsync();
        Assert.Equal(ServiceState.Blocked, h.Status.State);
        Assert.Equal(1, h.Status.OwnedRouteCount);
        Assert.Equal(0, Deletes(h));

        h.UseVpnDisconnected();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(ServiceState.Blocked, h.Status.State);
        Assert.Equal(NtmStatusCode.RouteConflict, h.Status.Code);
        Assert.Equal(0, h.Status.OwnedRouteCount);
        Assert.Equal(1, Deletes(h));
        Assert.NotNull(h.Coordinator.Ledger.Latch);

        h.UseVpnConnected();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(ServiceState.Blocked, h.Status.State);
        Assert.Equal(1, Creates(h));
    }

    [Fact]
    public async Task ExternalRemoval_Blocked_NoCreateAcrossNetworkChangesVpnReconnectAndRestart()
    {
        await using var h = await HealthyAsync();
        h.Table.SimulateExternalRemoval(PolicyJsonBuilder.RouteDestination);
        await h.NetworkChangedAsync();
        await h.NetworkChangedAsync();
        Assert.Equal(ServiceState.Blocked, h.Status.State);

        for (var i = 0; i < 10; i++)
        {
            await h.NetworkChangedAsync();
        }

        await ReconnectVpnAsync(h);
        await h.PollAsync();

        Assert.Equal(ServiceState.Blocked, h.Status.State);
        Assert.Equal(1, Creates(h));

        await h.RestartAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);
        await h.NetworkChangedAsync();

        Assert.Equal(ServiceState.Blocked, h.Status.State);
        Assert.Equal(NtmStatusCode.RouteConflict, h.Status.Code);
        Assert.Equal(1, Creates(h));
    }

    [Fact]
    public async Task ExternalRemoval_HigherRevisionAccepted_LiftsTheLatchAndAppliesAgain()
    {
        await using var h = await HealthyAsync();
        h.Table.SimulateExternalRemoval(PolicyJsonBuilder.RouteDestination);
        await h.NetworkChangedAsync();
        await h.NetworkChangedAsync();
        Assert.Equal(ServiceState.Blocked, h.Status.State);

        // The same revision again is not an acknowledgement.
        await h.PollAsync();
        Assert.Equal(ServiceState.Blocked, h.Status.State);

        h.UseActivePolicy(revision: 2);
        await h.PollAsync();

        var accepted = h.Events(1200)[^1];
        Assert.Equal("true", accepted.Context["latchCleared"]);
        Assert.Null(h.Coordinator.Ledger.Latch);
        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(2, Creates(h));
        Assert.Equal(2, h.Status.Policy!.Revision);
    }

    [Fact]
    public async Task OsDeniesTheAdd_BlockedWithTheLatchAndNeverRetried()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.Table.DenyNextAdd();

        await h.StartStableAsync();

        Assert.Equal(ServiceState.Blocked, h.Status.State);
        Assert.Equal(NtmStatusCode.RouteConflict, h.Status.Code);
        Assert.NotNull(h.Coordinator.Ledger.Latch);
        Assert.Equal("ROUTE_CONFLICT", Assert.Single(h.Events(1302)).Code);
        Assert.Equal(1, Creates(h));
        Assert.DoesNotContain(h.Table.Routes, r => r.Destination == Cidr.Parse(PolicyJsonBuilder.RouteDestination));

        await h.NetworkChangedAsync();
        await ReconnectVpnAsync(h);
        await h.RestartAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(ServiceState.Blocked, h.Status.State);
        Assert.Equal(1, Creates(h));
    }

    [Fact]
    public async Task VpnSessionEndsRightAfterTheApply_EnforcementSuspectedBlockedAndNoRetry()
    {
        await using var h = await HealthyAsync();

        h.UseVpnDisconnected();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(ServiceState.Blocked, h.Status.State);
        Assert.Equal(NtmStatusCode.EnforcementSuspected, h.Status.Code);
        Assert.Equal("ENFORCEMENT_SUSPECTED", Assert.Single(h.Events(1302)).Code);

        h.UseVpnConnected();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(ServiceState.Blocked, h.Status.State);
        Assert.Equal(1, Creates(h));
    }

    [Fact]
    public async Task VpnDisconnectLongAfterTheApply_IsOnlyAClosedGate_RollsBackWithoutLatching()
    {
        await using var h = await HealthyAsync();
        await h.AdvanceAsync(TimeSpan.FromMinutes(5));

        h.UseVpnDisconnected();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(ServiceState.AwaitingApproval, h.Status.State);
        Assert.Null(h.Coordinator.Ledger.Latch);
        Assert.Empty(h.Coordinator.Ledger.Owned);
        Assert.Equal(1, Deletes(h));
        Assert.Empty(h.Events(1302));
        Assert.Single(h.Events(1400));

        // The gate opens again with the VPN: the route is applied once more (no latch, so no T05 restriction).
        h.UseVpnConnected();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(2, Creates(h));
    }

    [Fact]
    public async Task ReplacedRoute_OwnershipAmbiguous_DegradedAndTheRouteIsNeverDeleted()
    {
        await using var h = await HealthyAsync();
        h.Table.SimulateReplace(PolicyJsonBuilder.RouteDestination, newMetric: 99);

        await h.NetworkChangedAsync();

        Assert.Equal(ServiceState.Degraded, h.Status.State);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, h.Status.Code);
        Assert.Equal("OWNERSHIP_AMBIGUOUS", Assert.Single(h.Events(1302)).Code);

        // Even a revocation cannot delete a route that is no longer provably the agent's (the table would record a violation).
        h.Admin.SetKillSwitch(true);
        await h.PollAsync();

        Assert.Equal(ServiceState.Degraded, h.Status.State);
        Assert.Equal(0, Deletes(h));
        Assert.Contains(h.Table.Routes, r => r.Metric == 99);
    }

    [Fact]
    public async Task ConflictLatched_GracefulRestart_StillBlockedFromTheJournal()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        h.Table.DenyNextAdd();
        await h.StartStableAsync();
        Assert.Equal(ServiceState.Blocked, h.Status.State);

        await h.RestartAsync(graceful: true);

        Assert.Equal(ServiceState.Blocked, h.Status.State);
        Assert.Contains(h.Journal.Records, r => r.Kind == JournalRecordKind.ConflictLatched);
        Assert.Equal(1, Creates(h));
    }
}
