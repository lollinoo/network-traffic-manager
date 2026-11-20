using System.Net;
using System.Text.Json.Nodes;
using Ntm.Core.Codes;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.State;
using Ntm.Core.Vpn;
using Ntm.Service.Orchestration;
using Ntm.Service.Tests.Builders;
using Ntm.Service.Tests.Fakes;
using Ntm.Service.Tests.Harness;

namespace Ntm.Service.Tests.Orchestration;

// Network and VPN changes (T01, T02, T08, NFR-04): every change is captured, assessed with hysteresis, audited as 1100 and reflected
// in the status; an inert (DiagnosticsOnly) service never writes a route whatever the VPN does.
public class NetworkChangeTests
{
    // A valid ApprovedRoutes policy whose mode is capped by the GPO (MaxMode absent): the VPN is assessed but nothing can be written.
    private static void UseCappedPolicy(ServiceHarness h) => h.Policy.Set(PolicyJsonBuilder.Active(h.Time.GetUtcNow()));

    private static int Creates(ServiceHarness h) => h.Table.Calls.Count(c => c.Kind == RouteCallKind.Create);

    private static int Deletes(ServiceHarness h) => h.Table.Calls.Count(c => c.Kind == RouteCallKind.Delete);

    [Fact]
    public async Task Start_InertPolicy_MonitoringNoApprovalDiagnosticsOnlyNoWrites()
    {
        await using var h = new ServiceHarness();
        h.Policy.Set(PolicyJsonBuilder.Inert());

        await h.StartStableAsync();

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(NtmStatusCode.NoApproval, h.Status.Code);
        Assert.Equal(PolicyMode.DiagnosticsOnly, h.Status.Policy!.Mode);
        Assert.True(h.Status.Policy.KillSwitch);
        // The inert policy names no VPN identity, so the VPN can never be assessed (fail-safe Unknown).
        Assert.Equal(VpnState.Unknown, h.Status.StableVpn);
        Assert.Contains(VpnEvidence.PolicyNoVpnIdentity, h.Status.Vpn!.Evidence);
        Assert.Empty(h.Table.Calls);
        Assert.Empty(h.Journal.Records);
    }

    [Fact]
    public async Task Start_PolicyCappedByTheGpo_VpnConnected_MonitoringNoApprovalAndNeverWrites()
    {
        await using var h = new ServiceHarness();
        UseCappedPolicy(h);

        await h.StartStableAsync();
        await h.NetworkChangedAsync();

        Assert.Equal(ServiceState.Monitoring, h.Status.State);
        Assert.Equal(NtmStatusCode.NoApproval, h.Status.Code);
        Assert.Equal(VpnState.Connected, h.Status.StableVpn);
        Assert.DoesNotContain(NtmStatusCode.VpnStateUnknown, h.Status.Reasons);
        Assert.Empty(h.Table.Calls);
        Assert.Empty(h.Journal.Records);
    }

    [Fact]
    public async Task VpnConnects_AuditsTheChangeOnceAndKeepsTheBeforeAfterSnapshots()
    {
        await using var h = new ServiceHarness();
        UseCappedPolicy(h);
        h.UseVpnDisconnected();
        await h.StartStableAsync();
        Assert.NotNull(h.Snapshots.LastVpnDisconnected);
        Assert.Null(h.Snapshots.VpnDiff());

        h.UseVpnConnected();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        var changes = h.Events(1100).Where(r => r.Code == "VPN_STATE_CHANGED" && r.Context["vpnState"] == "Connected").ToList();
        var change = Assert.Single(changes);
        Assert.Equal("High", change.Context["confidence"]);
        Assert.Equal("1", change.Context["networkGeneration"]);
        Assert.Equal(VpnState.Connected, h.Status.StableVpn);
        Assert.Equal(1, h.Status.VpnSessionGeneration);
        Assert.NotNull(h.Snapshots.LastVpnConnected);
        var diff = h.Snapshots.VpnDiff();
        Assert.NotNull(diff);
        Assert.Contains(diff.Changes, c => c.Area == DiffArea.Interface && c.Kind == ChangeKind.Modified);
        Assert.Empty(h.Table.Calls);
    }

    [Fact]
    public async Task VpnState_NeedsTwoConsistentAssessmentsBeforeItIsStable()
    {
        await using var h = new ServiceHarness();
        UseCappedPolicy(h);
        h.UseVpnDisconnected();

        await h.StartAsync();

        Assert.Equal(VpnState.Unknown, h.Status.StableVpn);
        Assert.Equal(VpnState.Disconnected, h.Status.Vpn!.State);
        Assert.Contains(NtmStatusCode.VpnStateUnknown, h.Status.Reasons);

        await h.AdvanceAsync(h.Options.VpnConfirmDelay - TimeSpan.FromMilliseconds(1));
        Assert.Equal(VpnState.Unknown, h.Status.StableVpn);

        await h.AdvanceAsync(TimeSpan.FromMilliseconds(1));
        Assert.Equal(VpnState.Disconnected, h.Status.StableVpn);
    }

    [Fact]
    public async Task NetworkChange_ThroughThePump_StatusAnd1100WithinFiveSeconds()
    {
        await using var h = new ServiceHarness();
        UseCappedPolicy(h);
        h.UseVpnDisconnected();
        await h.StartStableAsync();
        var source = new FakeNetworkChangeSource(h.Time);
        using var pump = new NetworkChangePump(source, h.Inbox, h.Time);
        await pump.StartAsync(TestContext.Current.CancellationToken);

        var t0 = h.Time.GetUtcNow();
        h.UseVpnConnected();
        // The Windows adapter coalesces a burst for about two seconds before it signals.
        h.Time.Advance(TimeSpan.FromSeconds(2));
        var signal = source.Push(NetworkChangeKinds.Route | NetworkChangeKinds.Interface);
        await WaitUntilAsync(() => h.Status.NetworkGeneration == signal.Generation);

        var change = h.Events(1100)[^1];
        Assert.True(change.Utc - t0 <= TimeSpan.FromSeconds(5));
        Assert.Equal("VPN_STATE_CHANGED", change.Code);
        Assert.Equal(signal.Generation, h.Status.NetworkGeneration);
        await pump.StopAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task InterfaceChange_ApprovedInterfaceLeaves_OwnershipReleasedWithoutDeletesThenAppliedAgainWhenItReturns()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        await h.StartStableAsync();
        Assert.Equal(ServiceState.Healthy, h.Status.State);

        // The OS drops the interface's routes with it: nothing to delete, and the exception is no longer applicable.
        h.Table.SimulateExternalRemoval(PolicyJsonBuilder.RouteDestination);
        h.Inventory.Returns(new SnapshotBuilder().EditPhysical(i => i with { OperStatus = OperStatus.Down }).Build());
        await h.NetworkChangedAsync();

        Assert.Equal(ServiceState.AwaitingApproval, h.Status.State);
        Assert.Equal(0, h.Status.OwnedRouteCount);
        Assert.Null(h.Coordinator.Ledger.Latch);
        Assert.Equal(0, Deletes(h));
        var released = Assert.Single(h.Events(1100), r => r.Context.GetValueOrDefault("reason") == "RemovedWithInterface");
        Assert.Equal(PolicyJsonBuilder.RouteExceptionId, released.Context["exceptionId"]);

        h.UseVpnConnected();
        await h.NetworkChangedAsync();
        await h.AdvanceAsync(h.Options.VpnConfirmDelay);

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(2, Creates(h));
        Assert.Equal(0, Deletes(h));
    }

    [Fact]
    public async Task PolicyRevision_ChangesTheNextHop_RollsBackOnlyThatRouteThenAppliesTheNewOne()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        await h.StartStableAsync();
        var oldNextHop = IPAddress.Parse(SnapshotBuilder.PhysicalGateway);
        var newNextHop = IPAddress.Parse("203.0.113.5");
        Assert.Equal(oldNextHop, Assert.Single(h.Coordinator.Ledger.Owned).Key.NextHop);

        h.Policy.Set(PolicyJsonBuilder.Active(h.Time.GetUtcNow(), revision: 2).With("/network/routeExceptions/0/nextHop", JsonValue.Create("203.0.113.5")));
        await h.PollAsync();

        Assert.Equal(ServiceState.Healthy, h.Status.State);
        Assert.Equal(
            [RouteCallKind.Create, RouteCallKind.Delete, RouteCallKind.Create],
            h.Table.Calls.Select(c => c.Kind));
        Assert.Equal(oldNextHop, h.Table.Calls[1].Request.NextHop);
        Assert.Equal(newNextHop, Assert.Single(h.Coordinator.Ledger.Owned).Key.NextHop);
        Assert.Null(h.Coordinator.Ledger.Latch);
        Assert.Contains(h.Events(1300), r => r.Context["removes"] == "1" && r.Context["adds"] == "1");
    }

    [Fact]
    public async Task NetworkSnapshotFails_TheVpnBecomesUnknownAndTheOwnedRouteIsRolledBack()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        await h.StartStableAsync();
        Assert.Equal(ServiceState.Healthy, h.Status.State);

        // Only the orchestrator's own capture fails (vendor data requested); the executor's route capture still works.
        h.Inventory.Returns(o => o.IncludeVendorEvents ? throw new InvalidOperationException("capture failed (fake)") : new SnapshotBuilder().Build());
        await h.NetworkChangedAsync();

        Assert.Equal(VpnState.Unknown, h.Status.StableVpn);
        Assert.Equal(ServiceState.AwaitingApproval, h.Status.State);
        Assert.Equal(NtmStatusCode.VpnStateUnknown, h.Status.Code);
        Assert.Equal(0, h.Status.OwnedRouteCount);
        Assert.Equal(1, Deletes(h));
        Assert.Contains(h.Events(1000), r => r.Code == "SERVICE_FAULT");
    }

    [Fact]
    public async Task IncompleteSnapshot_IsNeverTrustedAsAnAbsence_NoLatchAndNoDelete()
    {
        await using var h = new ServiceHarness();
        h.UseActivePolicy();
        await h.StartStableAsync();
        h.Table.SimulateExternalRemoval(PolicyJsonBuilder.RouteDestination);

        h.Inventory.Returns(new SnapshotBuilder().Incomplete("routes-unavailable").Build());
        await h.NetworkChangedAsync();
        await h.NetworkChangedAsync();

        Assert.Null(h.Coordinator.Ledger.Latch);
        Assert.NotEqual(ServiceState.Blocked, h.Status.State);
        Assert.Empty(h.Events(1302));
    }

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        while (!condition())
        {
            await Task.Delay(TimeSpan.FromMilliseconds(5), TimeProvider.System, limit.Token);
        }
    }
}
