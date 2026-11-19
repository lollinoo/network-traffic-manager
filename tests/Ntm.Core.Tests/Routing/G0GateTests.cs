using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Identity;
using Ntm.Core.Policy;
using Ntm.Core.Routing;
using Ntm.Core.Vpn;

namespace Ntm.Core.Tests.Routing;

public class G0GateTests
{
    private static readonly Guid InterfaceId = Guid.Parse("11111111-1111-1111-1111-111111111111");
    private static readonly DateTimeOffset Now = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

    private static readonly ModeDecision Approved = new(PolicyMode.ApprovedRoutes, ModeReason.Approved, NtmStatusCode.Ok);
    private static readonly VpnAssessment Connected = new(VpnState.Connected, Confidence.High, [], []);
    private static readonly NetworkIdentityResult Identified = new([new InterfaceIdentityCheck(InterfaceId, true, [])]);
    private static readonly NetworkIdentityResult Unidentified =
        new([new InterfaceIdentityCheck(InterfaceId, false, [IdentityFinding.InterfaceDown])]);
    private static readonly LedgerState Latched =
        LedgerState.Empty with { Latch = new ConflictLatch(Now, NtmStatusCode.RouteConflict, "policy-1", 1) };

    private static ModeDecision Mode(ModeReason reason, NtmStatusCode code)
        => new(PolicyMode.DiagnosticsOnly, reason, code);

    [Fact]
    public void Evaluate_AllConditionsHold_GateIsOpenWithOkCode()
    {
        var decision = G0Gate.Evaluate(Approved, Connected, Identified, LedgerState.Empty);

        Assert.True(decision.IsOpen);
        Assert.Empty(decision.Blockers);
        Assert.Equal(NtmStatusCode.Ok, decision.Code);
    }

    [Theory]
    [InlineData(GateBlocker.NoPolicy, NtmStatusCode.NoApproval)]
    [InlineData(GateBlocker.PolicyInvalid, NtmStatusCode.PolicyInvalid)]
    [InlineData(GateBlocker.KillSwitch, NtmStatusCode.NoApproval)]
    [InlineData(GateBlocker.AuthorizationExpired, NtmStatusCode.NoApproval)]
    [InlineData(GateBlocker.DiagnosticsOnlyMode, NtmStatusCode.NoApproval)]
    [InlineData(GateBlocker.ModeCapped, NtmStatusCode.NoApproval)]
    [InlineData(GateBlocker.VpnStateUnknown, NtmStatusCode.VpnStateUnknown)]
    [InlineData(GateBlocker.VpnNotConnected, NtmStatusCode.NoApproval)]
    [InlineData(GateBlocker.NetworkNotIdentified, NtmStatusCode.NoApproval)]
    [InlineData(GateBlocker.ConflictLatched, NtmStatusCode.RouteConflict)]
    [InlineData(GateBlocker.JournalUnhealthy, NtmStatusCode.RollbackIncomplete)]
    public void Evaluate_SingleConditionFails_GateClosesWithThatBlockerAndCode(GateBlocker blocker, NtmStatusCode code)
    {
        var mode = Approved;
        var vpn = Connected;
        var identity = Identified;
        var ledger = LedgerState.Empty;
        switch (blocker)
        {
            case GateBlocker.NoPolicy: mode = Mode(ModeReason.NoPolicy, code); break;
            case GateBlocker.PolicyInvalid: mode = Mode(ModeReason.PolicyInvalid, code); break;
            case GateBlocker.KillSwitch: mode = Mode(ModeReason.KillSwitch, code); break;
            case GateBlocker.AuthorizationExpired: mode = Mode(ModeReason.AuthorizationExpired, code); break;
            case GateBlocker.DiagnosticsOnlyMode: mode = Mode(ModeReason.DiagnosticsOnlyConfigured, code); break;
            case GateBlocker.ModeCapped: mode = Mode(ModeReason.ModeCapped, code); break;
            case GateBlocker.VpnStateUnknown: vpn = VpnAssessment.Unknown(); break;
            case GateBlocker.VpnNotConnected: vpn = new VpnAssessment(VpnState.Disconnected, Confidence.High, [], []); break;
            case GateBlocker.NetworkNotIdentified: identity = Unidentified; break;
            case GateBlocker.ConflictLatched: ledger = Latched; break;
            case GateBlocker.JournalUnhealthy: ledger = LedgerState.Empty with { Healthy = false }; break;
            default: throw new ArgumentOutOfRangeException(nameof(blocker), blocker, null);
        }

        var decision = G0Gate.Evaluate(mode, vpn, identity, ledger);

        Assert.False(decision.IsOpen);
        Assert.Equal([blocker], decision.Blockers);
        Assert.Equal(code, decision.Code);
    }

    [Fact]
    public void Evaluate_NoConfirmedIdentity_NoneResultClosesGate()
    {
        var decision = G0Gate.Evaluate(Approved, Connected, NetworkIdentityResult.None, LedgerState.Empty);

        Assert.False(decision.IsOpen);
        Assert.Equal([GateBlocker.NetworkNotIdentified], decision.Blockers);
    }

    [Fact]
    public void Evaluate_UnknownVpn_ReportsVpnStateUnknownCode()
    {
        var decision = G0Gate.Evaluate(Approved, VpnAssessment.Unknown(VpnEvidence.SnapshotIncomplete), Identified, LedgerState.Empty);

        Assert.False(decision.IsOpen);
        Assert.Equal(NtmStatusCode.VpnStateUnknown, decision.Code);
        Assert.Equal("VPN_STATE_UNKNOWN", WireName.Of(decision.Code));
    }

    [Fact]
    public void Evaluate_LatchedLedger_ReportsRouteConflictCode()
    {
        var decision = G0Gate.Evaluate(Approved, Connected, Identified, Latched);

        Assert.False(decision.IsOpen);
        Assert.Equal(NtmStatusCode.RouteConflict, decision.Code);
        Assert.Equal("ROUTE_CONFLICT", WireName.Of(decision.Code));
    }

    [Fact]
    public void Evaluate_EveryConditionFails_ListsBlockersInOrderAndCodeComesFromFirst()
    {
        var mode = Mode(ModeReason.PolicyInvalid, NtmStatusCode.PolicyInvalid);
        var unhealthyLatched = Latched with { Healthy = false };

        var decision = G0Gate.Evaluate(mode, VpnAssessment.Unknown(), Unidentified, unhealthyLatched);

        Assert.False(decision.IsOpen);
        Assert.Equal(
            [
                GateBlocker.PolicyInvalid, GateBlocker.VpnStateUnknown, GateBlocker.NetworkNotIdentified,
                GateBlocker.ConflictLatched, GateBlocker.JournalUnhealthy,
            ],
            decision.Blockers);
        Assert.Equal(NtmStatusCode.PolicyInvalid, decision.Code);
    }

    [Fact]
    public void Evaluate_VpnDisconnectedAndLatched_CodeComesFromFirstBlocker()
    {
        var vpn = new VpnAssessment(VpnState.Disconnected, Confidence.High, [], []);

        var decision = G0Gate.Evaluate(Approved, vpn, Identified, Latched);

        Assert.Equal([GateBlocker.VpnNotConnected, GateBlocker.ConflictLatched], decision.Blockers);
        Assert.Equal(NtmStatusCode.NoApproval, decision.Code);
    }
}
