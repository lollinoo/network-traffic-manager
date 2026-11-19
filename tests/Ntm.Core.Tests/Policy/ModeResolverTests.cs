using Ntm.Core.Codes;
using Ntm.Core.Policy;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Policy;

public class ModeResolverTests
{
    private static readonly DateTimeOffset Now = PolicyFactory.DefaultNowUtc;
    private static readonly AdminOverrides CapApprovedRoutes = new(false, PolicyMode.ApprovedRoutes);

    private static PolicyValidationResult Valid(ValidatedPolicy policy) => new(policy, []);

    private static PolicyValidationResult Invalid()
        => new(null, [new PolicyIssue(PolicyErrorCode.MissingField, IssueSeverity.Error, "/network")]);

    private static void AssertDecision(ModeDecision actual, PolicyMode mode, ModeReason reason, NtmStatusCode code)
    {
        Assert.Equal(new ModeDecision(mode, reason, code), actual);
    }

    [Fact]
    public void Resolve_NullResult_NoPolicy()
    {
        var decision = ModeResolver.Resolve(null, CapApprovedRoutes, Now);

        AssertDecision(decision, PolicyMode.DiagnosticsOnly, ModeReason.NoPolicy, NtmStatusCode.NoApproval);
    }

    [Fact]
    public void Resolve_MissingPolicyFile_NoPolicy()
    {
        var missing = new PolicyValidationResult(null, [new PolicyIssue(PolicyErrorCode.PolicyMissing, IssueSeverity.Error, "")]);

        var decision = ModeResolver.Resolve(missing, CapApprovedRoutes, Now);

        AssertDecision(decision, PolicyMode.DiagnosticsOnly, ModeReason.NoPolicy, NtmStatusCode.NoApproval);
    }

    [Fact]
    public void Resolve_InvalidPolicy_PolicyInvalid()
    {
        var decision = ModeResolver.Resolve(Invalid(), CapApprovedRoutes, Now);

        AssertDecision(decision, PolicyMode.DiagnosticsOnly, ModeReason.PolicyInvalid, NtmStatusCode.PolicyInvalid);
    }

    [Fact]
    public void Resolve_InvalidPolicyWithAdminKillSwitch_PolicyInvalidWins()
    {
        var decision = ModeResolver.Resolve(Invalid(), new AdminOverrides(true, PolicyMode.ApprovedRoutes), Now);

        AssertDecision(decision, PolicyMode.DiagnosticsOnly, ModeReason.PolicyInvalid, NtmStatusCode.PolicyInvalid);
    }

    [Fact]
    public void Resolve_FileKillSwitchOnApprovedRoutesPolicy_KillSwitch()
    {
        var result = Valid(PolicyFactory.Active(killSwitch: true));

        var decision = ModeResolver.Resolve(result, CapApprovedRoutes, Now);

        AssertDecision(decision, PolicyMode.DiagnosticsOnly, ModeReason.KillSwitch, NtmStatusCode.NoApproval);
    }

    [Fact]
    public void Resolve_GpoKillSwitchOnApprovedRoutesPolicy_KillSwitch()
    {
        var result = Valid(PolicyFactory.Active());

        var decision = ModeResolver.Resolve(result, new AdminOverrides(true, PolicyMode.ApprovedRoutes), Now);

        AssertDecision(decision, PolicyMode.DiagnosticsOnly, ModeReason.KillSwitch, NtmStatusCode.NoApproval);
    }

    [Fact]
    public void Resolve_KillSwitchAndExpiredAuthorization_KillSwitchWins()
    {
        var result = Valid(PolicyFactory.Active(killSwitch: true, authorizationValidUntilUtc: Now.AddMinutes(-1)));

        var decision = ModeResolver.Resolve(result, CapApprovedRoutes, Now);

        AssertDecision(decision, PolicyMode.DiagnosticsOnly, ModeReason.KillSwitch, NtmStatusCode.NoApproval);
    }

    [Fact]
    public void Resolve_AuthorizationExpired_AuthorizationExpired()
    {
        var result = Valid(PolicyFactory.Active(authorizationValidUntilUtc: Now.AddSeconds(-1)));

        var decision = ModeResolver.Resolve(result, CapApprovedRoutes, Now);

        AssertDecision(decision, PolicyMode.DiagnosticsOnly, ModeReason.AuthorizationExpired, NtmStatusCode.NoApproval);
    }

    [Fact]
    public void Resolve_AuthorizationExpiresExactlyNow_AuthorizationExpired()
    {
        var result = Valid(PolicyFactory.Active(authorizationValidUntilUtc: Now));

        var decision = ModeResolver.Resolve(result, CapApprovedRoutes, Now);

        AssertDecision(decision, PolicyMode.DiagnosticsOnly, ModeReason.AuthorizationExpired, NtmStatusCode.NoApproval);
    }

    [Fact]
    public void Resolve_AuthorizationExpiresAfterNow_Approved()
    {
        var result = Valid(PolicyFactory.Active(authorizationValidUntilUtc: Now.AddSeconds(1)));

        var decision = ModeResolver.Resolve(result, CapApprovedRoutes, Now);

        AssertDecision(decision, PolicyMode.ApprovedRoutes, ModeReason.Approved, NtmStatusCode.Ok);
    }

    [Fact]
    public void Resolve_ApprovedRoutesWithoutValidUntil_AuthorizationExpired()
    {
        var active = PolicyFactory.Active();
        var policy = active with { Authorization = active.Authorization with { ValidUntilUtc = null } };

        var decision = ModeResolver.Resolve(Valid(policy), CapApprovedRoutes, Now);

        AssertDecision(decision, PolicyMode.DiagnosticsOnly, ModeReason.AuthorizationExpired, NtmStatusCode.NoApproval);
    }

    [Fact]
    public void Resolve_ExpiredAuthorizationAndAdminCapAbsent_AuthorizationExpiredWins()
    {
        var result = Valid(PolicyFactory.Active(authorizationValidUntilUtc: Now.AddDays(-1)));

        var decision = ModeResolver.Resolve(result, AdminOverrides.Default, Now);

        AssertDecision(decision, PolicyMode.DiagnosticsOnly, ModeReason.AuthorizationExpired, NtmStatusCode.NoApproval);
    }

    [Fact]
    public void Resolve_InertSpecPolicy_NoApproval()
    {
        var decision = ModeResolver.Resolve(Valid(PolicyFactory.Inert()), CapApprovedRoutes, Now);

        Assert.Equal(PolicyMode.DiagnosticsOnly, decision.EffectiveMode);
        Assert.Equal(NtmStatusCode.NoApproval, decision.Code);
    }

    [Fact]
    public void Resolve_DiagnosticsOnlyPolicyWithoutKillSwitch_DiagnosticsOnlyConfigured()
    {
        var policy = PolicyFactory.Inert() with { KillSwitch = false };

        var decision = ModeResolver.Resolve(Valid(policy), CapApprovedRoutes, Now);

        AssertDecision(decision, PolicyMode.DiagnosticsOnly, ModeReason.DiagnosticsOnlyConfigured, NtmStatusCode.NoApproval);
    }

    [Fact]
    public void Resolve_DiagnosticsOnlyPolicyAndCapDiagnosticsOnly_DiagnosticsOnlyConfiguredWins()
    {
        var policy = PolicyFactory.Inert() with { KillSwitch = false };

        var decision = ModeResolver.Resolve(Valid(policy), AdminOverrides.Default, Now);

        AssertDecision(decision, PolicyMode.DiagnosticsOnly, ModeReason.DiagnosticsOnlyConfigured, NtmStatusCode.NoApproval);
    }

    [Fact]
    public void Resolve_GpoCapAbsent_ModeCapped()
    {
        var decision = ModeResolver.Resolve(Valid(PolicyFactory.Active()), AdminOverrides.Default, Now);

        AssertDecision(decision, PolicyMode.DiagnosticsOnly, ModeReason.ModeCapped, NtmStatusCode.NoApproval);
    }

    [Fact]
    public void Resolve_ValidActivePolicyWithCapApprovedRoutes_Approved()
    {
        var decision = ModeResolver.Resolve(Valid(PolicyFactory.Active()), CapApprovedRoutes, Now);

        AssertDecision(decision, PolicyMode.ApprovedRoutes, ModeReason.Approved, NtmStatusCode.Ok);
    }
}
