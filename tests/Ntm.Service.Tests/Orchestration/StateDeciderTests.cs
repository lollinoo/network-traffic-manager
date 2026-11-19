using System.Net;
using Ntm.Core.Codes;
using Ntm.Core.Identity;
using Ntm.Core.Net;
using Ntm.Core.Policy;
using Ntm.Core.Routing;
using Ntm.Core.State;
using Ntm.Service.Orchestration;

namespace Ntm.Service.Tests.Orchestration;

public class StateDeciderTests
{
    private static readonly ModeDecision Approved = new(PolicyMode.ApprovedRoutes, ModeReason.Approved, NtmStatusCode.Ok);
    private static readonly GateDecision Open = new(true, [], NtmStatusCode.Ok);

    private static DecisionInput Input(
        PolicyStatus policy = PolicyStatus.Valid, ModeDecision? mode = null, bool killSwitch = false, bool latched = false,
        bool degraded = false, GateDecision? gate = null, RoutePlan? plan = null, int owned = 0, bool stop = false)
        => new(policy, mode ?? Approved, killSwitch, latched, degraded, gate ?? Open, plan ?? Plan(), owned, stop);

    private static PolicyStatus Status(bool missing) => missing ? PolicyStatus.Missing : PolicyStatus.Invalid;

    private static GateDecision Closed(NtmStatusCode code, GateBlocker blocker) => new(false, [blocker], code);

    private static ModeDecision Diagnostics(ModeReason reason, NtmStatusCode code = NtmStatusCode.NoApproval)
        => new(PolicyMode.DiagnosticsOnly, reason, code);

    private static PlannedRouteOp Op(string id, PlannedAction action)
        => new(id, action, new RouteKey(Guid.Empty, Cidr.Parse("192.0.2.0/24"), IPAddress.Parse("203.0.113.1")), 1, 25, null);

    private static RoutePlan Plan(params PlannedRouteOp[] ops)
        => new(Guid.Empty, "p", 1, "fp", DateTimeOffset.UnixEpoch, Approved, NetworkIdentityResult.None, Open, ops);

    // Row: stop.
    [Fact]
    public void Decide_StopWithOwnedRoutes_RollbackAllThenStopped()
    {
        var d = StateDecider.Decide(Input(stop: true, owned: 2));

        Assert.Equal(RouteAction.RollbackAll, d.Action);
        Assert.Equal(ServiceState.Stopped, d.Target);
        Assert.Null(d.RollbackIds);
    }

    [Fact]
    public void Decide_StopWithoutOwnedRoutes_NoneStopped()
    {
        var d = StateDecider.Decide(Input(stop: true));

        Assert.Equal(RouteAction.None, d.Action);
        Assert.Equal(ServiceState.Stopped, d.Target);
    }

    [Fact]
    public void Decide_StopWhileDegradedLatchedAndKillSwitch_StopWins()
    {
        var d = StateDecider.Decide(Input(stop: true, owned: 1, degraded: true, latched: true, killSwitch: true));

        Assert.Equal(RouteAction.RollbackAll, d.Action);
        Assert.Equal(ServiceState.Stopped, d.Target);
    }

    // Row: degraded marker.
    [Fact]
    public void Decide_DegradedNotRevoked_DoesNothing()
    {
        var d = StateDecider.Decide(Input(degraded: true, owned: 2));

        Assert.Equal(RouteAction.None, d.Action);
        Assert.Equal(ServiceState.Degraded, d.Target);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, d.Code);
    }

    [Fact]
    public void Decide_DegradedWithKillSwitchMode_RollsBackAll()
    {
        var d = StateDecider.Decide(Input(degraded: true, owned: 2, killSwitch: true, mode: Diagnostics(ModeReason.KillSwitch)));

        Assert.Equal(RouteAction.RollbackAll, d.Action);
        Assert.Equal(ServiceState.Degraded, d.Target);
    }

    [Fact]
    public void Decide_DegradedWithKillSwitchFlagOnly_RollsBackAll()
    {
        var d = StateDecider.Decide(Input(degraded: true, owned: 1, killSwitch: true));

        Assert.Equal(RouteAction.RollbackAll, d.Action);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Decide_DegradedWithoutValidPolicy_RollsBackAll(bool missing)
    {
        var d = StateDecider.Decide(Input(Status(missing), degraded: true, owned: 1));

        Assert.Equal(RouteAction.RollbackAll, d.Action);
        Assert.Equal(ServiceState.Degraded, d.Target);
    }

    [Fact]
    public void Decide_DegradedWithExpiredAuthorization_RollsBackAll()
    {
        var d = StateDecider.Decide(Input(degraded: true, owned: 1, mode: Diagnostics(ModeReason.AuthorizationExpired)));

        Assert.Equal(RouteAction.RollbackAll, d.Action);
    }

    [Fact]
    public void Decide_DegradedWithModeNotApprovedRoutes_RollsBackAll()
    {
        var d = StateDecider.Decide(Input(degraded: true, owned: 1, mode: Diagnostics(ModeReason.ModeCapped)));

        Assert.Equal(RouteAction.RollbackAll, d.Action);
    }

    [Fact]
    public void Decide_DegradedRevokedWithoutOwnedRoutes_NoneDegraded()
    {
        var d = StateDecider.Decide(Input(degraded: true, killSwitch: true));

        Assert.Equal(RouteAction.None, d.Action);
        Assert.Equal(ServiceState.Degraded, d.Target);
    }

    [Fact]
    public void Decide_DegradedBeatsLatchAndClosedGate_StaysDegraded()
    {
        var d = StateDecider.Decide(Input(degraded: true, latched: true, owned: 1,
            gate: Closed(NtmStatusCode.VpnStateUnknown, GateBlocker.VpnStateUnknown)));

        Assert.Equal(RouteAction.None, d.Action);
        Assert.Equal(ServiceState.Degraded, d.Target);
    }

    // Rows: policy missing / invalid, kill switch, DiagnosticsOnly, expired, ModeCapped.
    [Theory]
    [InlineData(true, NtmStatusCode.NoApproval)]
    [InlineData(false, NtmStatusCode.PolicyInvalid)]
    public void Decide_PolicyNotValid_RollsBackOwnedAndMonitors(bool missing, NtmStatusCode code)
    {
        var d = StateDecider.Decide(Input(Status(missing), mode: Diagnostics(ModeReason.PolicyInvalid, code), owned: 2));

        Assert.Equal(RouteAction.RollbackAll, d.Action);
        Assert.Equal(ServiceState.Monitoring, d.Target);
        Assert.Equal(code, d.Code);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Decide_PolicyNotValidWithoutOwned_NoneMonitoring(bool missing)
    {
        var d = StateDecider.Decide(Input(Status(missing), mode: Diagnostics(ModeReason.NoPolicy)));

        Assert.Equal(RouteAction.None, d.Action);
        Assert.Equal(ServiceState.Monitoring, d.Target);
    }

    [Fact]
    public void Decide_InvalidPolicyWithApprovedModeInput_StillPolicyInvalidCode()
    {
        var d = StateDecider.Decide(Input(PolicyStatus.Invalid, owned: 1));

        Assert.Equal(NtmStatusCode.PolicyInvalid, d.Code);
        Assert.Equal(RouteAction.RollbackAll, d.Action);
    }

    [Fact]
    public void Decide_KillSwitchWithOwned_RollsBackAllAndMonitors()
    {
        var d = StateDecider.Decide(Input(killSwitch: true, mode: Diagnostics(ModeReason.KillSwitch), owned: 3));

        Assert.Equal(RouteAction.RollbackAll, d.Action);
        Assert.Equal(ServiceState.Monitoring, d.Target);
        Assert.Equal(NtmStatusCode.NoApproval, d.Code);
    }

    [Fact]
    public void Decide_KillSwitchWithoutOwned_NoneMonitoring()
    {
        var d = StateDecider.Decide(Input(killSwitch: true, mode: Diagnostics(ModeReason.KillSwitch)));

        Assert.Equal(RouteAction.None, d.Action);
        Assert.Equal(ServiceState.Monitoring, d.Target);
    }

    [Fact]
    public void Decide_KillSwitchWhileLatched_RollsBackAndMonitorsNotBlocked()
    {
        var d = StateDecider.Decide(Input(killSwitch: true, latched: true, mode: Diagnostics(ModeReason.KillSwitch), owned: 1));

        Assert.Equal(RouteAction.RollbackAll, d.Action);
        Assert.Equal(ServiceState.Monitoring, d.Target);
    }

    [Fact]
    public void Decide_KillSwitchFlagWithStaleApprovedMode_StillRevokes()
    {
        var d = StateDecider.Decide(Input(killSwitch: true, owned: 1));

        Assert.Equal(RouteAction.RollbackAll, d.Action);
        Assert.Equal(ServiceState.Monitoring, d.Target);
        Assert.Equal(NtmStatusCode.NoApproval, d.Code);
    }

    [Fact]
    public void Decide_DiagnosticsOnlyWithOwned_RollsBackAll()
    {
        var d = StateDecider.Decide(Input(mode: Diagnostics(ModeReason.DiagnosticsOnlyConfigured), owned: 1));

        Assert.Equal(RouteAction.RollbackAll, d.Action);
        Assert.Equal(ServiceState.Monitoring, d.Target);
        Assert.Equal(NtmStatusCode.NoApproval, d.Code);
    }

    [Fact]
    public void Decide_DiagnosticsOnlyWithoutOwned_NoneMonitoring()
    {
        var d = StateDecider.Decide(Input(mode: Diagnostics(ModeReason.DiagnosticsOnlyConfigured)));

        Assert.Equal(RouteAction.None, d.Action);
        Assert.Equal(ServiceState.Monitoring, d.Target);
    }

    [Fact]
    public void Decide_ExpiredAuthorizationWhileLatched_RollsBackOwned()
    {
        var d = StateDecider.Decide(Input(latched: true, mode: Diagnostics(ModeReason.AuthorizationExpired), owned: 2));

        Assert.Equal(RouteAction.RollbackAll, d.Action);
        Assert.Equal(ServiceState.Monitoring, d.Target);
    }

    [Fact]
    public void Decide_ModeCapped_RollsBackOwnedAndMonitors()
    {
        var d = StateDecider.Decide(Input(mode: Diagnostics(ModeReason.ModeCapped), owned: 1));

        Assert.Equal(RouteAction.RollbackAll, d.Action);
        Assert.Equal(ServiceState.Monitoring, d.Target);
    }

    [Fact]
    public void Decide_ModeCappedWithoutOwned_NoneMonitoring()
    {
        var d = StateDecider.Decide(Input(mode: Diagnostics(ModeReason.ModeCapped)));

        Assert.Equal(RouteAction.None, d.Action);
        Assert.Equal(ServiceState.Monitoring, d.Target);
    }

    // Row: latch.
    [Fact]
    public void Decide_LatchedValidApprovedPolicy_NoneBlockedKeepsOwned()
    {
        var d = StateDecider.Decide(Input(latched: true, owned: 2));

        Assert.Equal(RouteAction.None, d.Action);
        Assert.Equal(ServiceState.Blocked, d.Target);
        Assert.Equal(NtmStatusCode.RouteConflict, d.Code);
    }

    [Fact]
    public void Decide_LatchedWithAddsInPlan_NeverApplies()
    {
        var d = StateDecider.Decide(Input(latched: true, plan: Plan(Op("a", PlannedAction.Add))));

        Assert.Equal(RouteAction.None, d.Action);
        Assert.Equal(ServiceState.Blocked, d.Target);
    }

    // The latch alone closes the gate (G0 reports ConflictLatched): it forbids re-applying but keeps what is still owned.
    [Fact]
    public void Decide_LatchedAsTheOnlyBlocker_BlockedNotRolledBack()
    {
        var d = StateDecider.Decide(Input(latched: true, owned: 1,
            gate: Closed(NtmStatusCode.RouteConflict, GateBlocker.ConflictLatched)));

        Assert.Equal(RouteAction.None, d.Action);
        Assert.Equal(ServiceState.Blocked, d.Target);
        Assert.Equal(NtmStatusCode.RouteConflict, d.Code);
    }

    // Lead decision: the closed gate removes the owned routes even while latched; the status stays Blocked / RouteConflict.
    [Theory]
    [InlineData(GateBlocker.VpnStateUnknown, NtmStatusCode.VpnStateUnknown)]
    [InlineData(GateBlocker.VpnNotConnected, NtmStatusCode.NoApproval)]
    [InlineData(GateBlocker.NetworkNotIdentified, NtmStatusCode.NoApproval)]
    [InlineData(GateBlocker.JournalUnhealthy, NtmStatusCode.RollbackIncomplete)]
    [InlineData(GateBlocker.ExceptionRejected, NtmStatusCode.RouteConflict)]
    public void Decide_LatchedAndAnotherBlockerClosesTheGate_RollsBackAllAndStaysBlocked(GateBlocker blocker, NtmStatusCode code)
    {
        var d = StateDecider.Decide(Input(latched: true, owned: 2,
            gate: new GateDecision(false, [blocker, GateBlocker.ConflictLatched], code)));

        Assert.Equal(RouteAction.RollbackAll, d.Action);
        Assert.Null(d.RollbackIds);
        Assert.Equal(ServiceState.Blocked, d.Target);
        Assert.Equal(NtmStatusCode.RouteConflict, d.Code);
    }

    [Fact]
    public void Decide_LatchedAndAnotherBlockerWithoutOwned_NoneBlocked()
    {
        var d = StateDecider.Decide(Input(latched: true,
            gate: new GateDecision(false, [GateBlocker.VpnNotConnected, GateBlocker.ConflictLatched], NtmStatusCode.NoApproval)));

        Assert.Equal(RouteAction.None, d.Action);
        Assert.Equal(ServiceState.Blocked, d.Target);
    }

    [Fact]
    public void Decide_LatchedAndAnotherBlockerWithAddsInPlan_RemovesAndNeverApplies()
    {
        var d = StateDecider.Decide(Input(latched: true, owned: 1, plan: Plan(Op("a", PlannedAction.Add)),
            gate: new GateDecision(false, [GateBlocker.VpnStateUnknown, GateBlocker.ConflictLatched], NtmStatusCode.VpnStateUnknown)));

        Assert.Equal(RouteAction.RollbackAll, d.Action);
        Assert.Equal(ServiceState.Blocked, d.Target);
    }

    // Row: gate closed (PLAN: immediate rollback).
    [Fact]
    public void Decide_GateClosedWithOwned_RollsBackAllAwaitingApproval()
    {
        var d = StateDecider.Decide(Input(owned: 2, gate: Closed(NtmStatusCode.VpnStateUnknown, GateBlocker.VpnStateUnknown)));

        Assert.Equal(RouteAction.RollbackAll, d.Action);
        Assert.Equal(ServiceState.AwaitingApproval, d.Target);
        Assert.Equal(NtmStatusCode.VpnStateUnknown, d.Code);
    }

    [Fact]
    public void Decide_GateClosedWithoutOwned_NoneAwaitingApproval()
    {
        var d = StateDecider.Decide(Input(gate: Closed(NtmStatusCode.NoApproval, GateBlocker.NetworkNotIdentified)));

        Assert.Equal(RouteAction.None, d.Action);
        Assert.Equal(ServiceState.AwaitingApproval, d.Target);
        Assert.Equal(NtmStatusCode.NoApproval, d.Code);
    }

    // Rows: gate open.
    [Fact]
    public void Decide_GateOpenWithAdds_Apply()
    {
        var d = StateDecider.Decide(Input(plan: Plan(Op("a", PlannedAction.Add), Op("b", PlannedAction.Keep))));

        Assert.Equal(RouteAction.Apply, d.Action);
        Assert.Equal(ServiceState.Healthy, d.Target);
        Assert.Equal(NtmStatusCode.Ok, d.Code);
        Assert.Null(d.RollbackIds);
    }

    [Fact]
    public void Decide_GateOpenWithRemovesOnly_RollbackSubset()
    {
        var d = StateDecider.Decide(Input(owned: 2, plan: Plan(Op("a", PlannedAction.Remove), Op("b", PlannedAction.Keep))));

        Assert.Equal(RouteAction.RollbackSubset, d.Action);
        Assert.Equal(["a"], d.RollbackIds);
        Assert.Equal(ServiceState.Healthy, d.Target);
    }

    [Fact]
    public void Decide_GateOpenWithRemovesAndAdds_RollbackSubsetThenApply()
    {
        var d = StateDecider.Decide(Input(owned: 1,
            plan: Plan(Op("old", PlannedAction.Remove), Op("new", PlannedAction.Add), Op("old", PlannedAction.Remove))));

        Assert.Equal(RouteAction.RollbackSubsetThenApply, d.Action);
        Assert.Equal(["old"], d.RollbackIds);
        Assert.Equal(ServiceState.Healthy, d.Target);
    }

    [Fact]
    public void Decide_GateOpenPlanSatisfied_NoneHealthy()
    {
        var d = StateDecider.Decide(Input(owned: 1,
            plan: Plan(Op("a", PlannedAction.Keep), Op("b", PlannedAction.SkipPreexisting), Op("c", PlannedAction.Inactive))));

        Assert.Equal(RouteAction.None, d.Action);
        Assert.Equal(ServiceState.Healthy, d.Target);
        Assert.Equal(NtmStatusCode.Ok, d.Code);
    }

    [Fact]
    public void Decide_GateOpenRejectedOpsOnly_NoneHealthy()
    {
        var d = StateDecider.Decide(Input(plan: Plan(Op("a", PlannedAction.Reject))));

        Assert.Equal(RouteAction.None, d.Action);
        Assert.Equal(ServiceState.Healthy, d.Target);
    }

    [Fact]
    public void Decide_GateOpenEmptyPlan_NoneHealthy()
    {
        var d = StateDecider.Decide(Input());

        Assert.Equal(RouteAction.None, d.Action);
        Assert.Equal(ServiceState.Healthy, d.Target);
    }

    [Fact]
    public void Decide_GateOpenWithoutPlan_FailsClosedAwaitingApproval()
    {
        var d = StateDecider.Decide(new DecisionInput(PolicyStatus.Valid, Approved, false, false, false, Open, null, 0, false));

        Assert.Equal(RouteAction.None, d.Action);
        Assert.Equal(ServiceState.AwaitingApproval, d.Target);
    }

    // Precedence between rows.
    [Fact]
    public void Decide_RevocationBeatsClosedGate_UsesModeCode()
    {
        var d = StateDecider.Decide(Input(owned: 1, mode: Diagnostics(ModeReason.KillSwitch), killSwitch: true,
            gate: Closed(NtmStatusCode.VpnStateUnknown, GateBlocker.VpnStateUnknown)));

        Assert.Equal(ServiceState.Monitoring, d.Target);
        Assert.Equal(NtmStatusCode.NoApproval, d.Code);
    }
}
