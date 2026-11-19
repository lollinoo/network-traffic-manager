using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Identity;
using Ntm.Core.Policy;
using Ntm.Core.Vpn;

namespace Ntm.Core.Routing;

public static class G0Gate
{
    public static GateDecision Evaluate(ModeDecision mode, VpnAssessment vpn, NetworkIdentityResult identity, LedgerState ledger)
    {
        ArgumentNullException.ThrowIfNull(mode);
        ArgumentNullException.ThrowIfNull(vpn);
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(ledger);

        var blockers = new List<GateBlocker>();
        var code = NtmStatusCode.Ok;

        void Block(GateBlocker blocker, NtmStatusCode blockerCode)
        {
            if (blockers.Count == 0)
            {
                code = blockerCode;
            }

            blockers.Add(blocker);
        }

        switch (mode.Reason)
        {
            case ModeReason.NoPolicy: Block(GateBlocker.NoPolicy, mode.Code); break;
            case ModeReason.PolicyInvalid: Block(GateBlocker.PolicyInvalid, mode.Code); break;
            case ModeReason.KillSwitch: Block(GateBlocker.KillSwitch, mode.Code); break;
            case ModeReason.AuthorizationExpired: Block(GateBlocker.AuthorizationExpired, mode.Code); break;
            case ModeReason.DiagnosticsOnlyConfigured: Block(GateBlocker.DiagnosticsOnlyMode, mode.Code); break;
            case ModeReason.ModeCapped: Block(GateBlocker.ModeCapped, mode.Code); break;
            case ModeReason.Approved: break;
            default: throw new ArgumentOutOfRangeException(nameof(mode), mode.Reason, "Undefined mode reason.");
        }

        if (!vpn.IsKnown)
        {
            Block(GateBlocker.VpnStateUnknown, NtmStatusCode.VpnStateUnknown);
        }
        else if (vpn.State != VpnState.Connected)
        {
            Block(GateBlocker.VpnNotConnected, NtmStatusCode.NoApproval);
        }

        if (!identity.AnyConfirmed)
        {
            Block(GateBlocker.NetworkNotIdentified, NtmStatusCode.NoApproval);
        }

        if (ledger.Latch is not null)
        {
            Block(GateBlocker.ConflictLatched, NtmStatusCode.RouteConflict);
        }

        if (!ledger.Healthy)
        {
            Block(GateBlocker.JournalUnhealthy, NtmStatusCode.RollbackIncomplete);
        }

        return new GateDecision(blockers.Count == 0, blockers, code);
    }
}
