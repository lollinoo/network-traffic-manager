using Ntm.Core.Codes;

namespace Ntm.Core.Policy;

public static class ModeResolver
{
    // First match wins. VPN, EDR and Windows constraints are never inputs: they only close the G0 gate.
    public static ModeDecision Resolve(PolicyValidationResult? result, AdminOverrides admin, DateTimeOffset nowUtc)
    {
        if (result is null || result.IsMissing)
        {
            return DiagnosticsOnly(ModeReason.NoPolicy);
        }

        if (result.Policy is not { } policy)
        {
            return new ModeDecision(PolicyMode.DiagnosticsOnly, ModeReason.PolicyInvalid, NtmStatusCode.PolicyInvalid);
        }

        if (policy.KillSwitch || admin.KillSwitch)
        {
            return DiagnosticsOnly(ModeReason.KillSwitch);
        }

        // A null ValidUntilUtc compares false, so it counts as expired.
        if (policy.Mode == PolicyMode.ApprovedRoutes && !(policy.Authorization.ValidUntilUtc > nowUtc))
        {
            return DiagnosticsOnly(ModeReason.AuthorizationExpired);
        }

        if (policy.Mode == PolicyMode.DiagnosticsOnly)
        {
            return DiagnosticsOnly(ModeReason.DiagnosticsOnlyConfigured);
        }

        // Fail closed: only an explicit ApprovedRoutes cap approves; any other value, defined or not, caps.
        if (admin.MaxMode != PolicyMode.ApprovedRoutes)
        {
            return DiagnosticsOnly(ModeReason.ModeCapped);
        }

        return new ModeDecision(PolicyMode.ApprovedRoutes, ModeReason.Approved, NtmStatusCode.Ok);
    }

    private static ModeDecision DiagnosticsOnly(ModeReason reason)
        => new(PolicyMode.DiagnosticsOnly, reason, NtmStatusCode.NoApproval);
}
