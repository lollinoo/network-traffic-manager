using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Time.Testing;
using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Identity;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.Routing;
using Ntm.Core.Tests.TestKit;
using Ntm.Core.Vpn;

namespace Ntm.Core.Tests.Qa;

// QA hardening for SPEC 9.3 precedence (ModeResolver) and the G0 gate (G0Gate): boundaries, hostile inputs, end-to-end pipeline.
public class ModeAndGateEdgeTests
{
    private static readonly DateTimeOffset Now = PolicyFactory.DefaultNowUtc;
    private static readonly AdminOverrides CapApproved = new(false, PolicyMode.ApprovedRoutes);
    private static readonly Guid InterfaceId = PolicyFactory.ApprovedInterfaceId;

    private static readonly ModeDecision ApprovedMode = new(PolicyMode.ApprovedRoutes, ModeReason.Approved, NtmStatusCode.Ok);
    private static readonly VpnAssessment ConnectedVpn = new(VpnState.Connected, Confidence.High, [], []);
    private static readonly NetworkIdentityResult Identified = new([new InterfaceIdentityCheck(InterfaceId, true, [])]);
    private static readonly NetworkIdentityResult Unidentified =
        new([new InterfaceIdentityCheck(InterfaceId, false, [IdentityFinding.InterfaceDown])]);
    private static readonly LedgerState Latched =
        LedgerState.Empty with { Latch = new ConflictLatch(Now, NtmStatusCode.RouteConflict, "p", 1) };

    private static PolicyValidationResult Valid(ValidatedPolicy policy) => new(policy, []);

    private static PolicyValidationResult Malformed()
        => new(null, [new PolicyIssue(PolicyErrorCode.PolicyMalformed, IssueSeverity.Error, "")]);

    private static PolicyValidationResult Missing()
        => new(null, [new PolicyIssue(PolicyErrorCode.PolicyMissing, IssueSeverity.Error, "")]);

    private static ValidatedPolicy WithValidUntil(DateTimeOffset? validUntil)
    {
        var active = PolicyFactory.Active();
        return active with { Authorization = active.Authorization with { ValidUntilUtc = validUntil } };
    }

    private static PolicyValidationResult Load(byte[] json, SignatureStatus signature = SignatureStatus.NotPresent,
        AcceptedRevision? lastAccepted = null)
        => PolicyLoader.Load(new PolicySourceData(PolicySourceStatus.Ok, json, signature), lastAccepted, Now);

    private static GateDecision Gate(ModeDecision mode, VpnAssessment? vpn = null, NetworkIdentityResult? identity = null,
        LedgerState? ledger = null)
        => G0Gate.Evaluate(mode, vpn ?? ConnectedVpn, identity ?? Identified, ledger ?? LedgerState.Empty);

    private static GateBlocker BlockerFor(ModeReason reason) => reason switch
    {
        ModeReason.NoPolicy => GateBlocker.NoPolicy,
        ModeReason.PolicyInvalid => GateBlocker.PolicyInvalid,
        ModeReason.KillSwitch => GateBlocker.KillSwitch,
        ModeReason.AuthorizationExpired => GateBlocker.AuthorizationExpired,
        ModeReason.DiagnosticsOnlyConfigured => GateBlocker.DiagnosticsOnlyMode,
        ModeReason.ModeCapped => GateBlocker.ModeCapped,
        _ => throw new ArgumentOutOfRangeException(nameof(reason), reason, null),
    };

    public static TheoryData<ModeReason> BlockingReasons => new(
        ModeReason.NoPolicy, ModeReason.PolicyInvalid, ModeReason.KillSwitch, ModeReason.AuthorizationExpired,
        ModeReason.DiagnosticsOnlyConfigured, ModeReason.ModeCapped);

    // ===== ModeResolver: precedence matrix against an independent oracle =====

    public static TheoryData<string, bool, PolicyMode> PrecedenceMatrix()
    {
        var data = new TheoryData<string, bool, PolicyMode>();
        foreach (var kind in new[] { "Null", "Missing", "Malformed", "Inert", "InertNoKill", "ActiveKill", "ActiveExpired", "Active" })
        {
            foreach (var adminKill in new[] { false, true })
            {
                foreach (var cap in new[] { PolicyMode.DiagnosticsOnly, PolicyMode.ApprovedRoutes })
                {
                    data.Add(kind, adminKill, cap);
                }
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(PrecedenceMatrix))]
    public void Resolve_PrecedenceMatrix_FirstMatchWinsPerSpec93(string kind, bool adminKill, PolicyMode cap)
    {
        PolicyValidationResult? result = kind switch
        {
            "Null" => null,
            "Missing" => Missing(),
            "Malformed" => Malformed(),
            "Inert" => Valid(PolicyFactory.Inert()),
            "InertNoKill" => Valid(PolicyFactory.Inert() with { KillSwitch = false }),
            "ActiveKill" => Valid(PolicyFactory.Active(killSwitch: true)),
            "ActiveExpired" => Valid(PolicyFactory.Active(authorizationValidUntilUtc: Now.AddTicks(-1))),
            _ => Valid(PolicyFactory.Active()),
        };
        var fileKill = kind is "Inert" or "ActiveKill";
        var expected = kind switch
        {
            "Null" or "Missing" => ModeReason.NoPolicy,
            "Malformed" => ModeReason.PolicyInvalid,
            _ when fileKill || adminKill => ModeReason.KillSwitch,
            "ActiveExpired" => ModeReason.AuthorizationExpired,
            "InertNoKill" => ModeReason.DiagnosticsOnlyConfigured,
            _ when cap == PolicyMode.DiagnosticsOnly => ModeReason.ModeCapped,
            _ => ModeReason.Approved,
        };

        var decision = ModeResolver.Resolve(result, new AdminOverrides(adminKill, cap), Now);

        Assert.Equal(expected, decision.Reason);
        Assert.Equal(expected == ModeReason.Approved ? PolicyMode.ApprovedRoutes : PolicyMode.DiagnosticsOnly, decision.EffectiveMode);
        Assert.Equal(
            expected switch
            {
                ModeReason.Approved => NtmStatusCode.Ok,
                ModeReason.PolicyInvalid => NtmStatusCode.PolicyInvalid,
                _ => NtmStatusCode.NoApproval,
            },
            decision.Code);
    }

    // ===== ModeResolver: missing / invalid =====

    [Fact]
    public void Resolve_MissingPolicyWithAdminKillSwitch_NoPolicyWins()
    {
        var decision = ModeResolver.Resolve(Missing(), new AdminOverrides(true, PolicyMode.ApprovedRoutes), Now);

        Assert.Equal(ModeReason.NoPolicy, decision.Reason);
    }

    [Fact]
    public void Resolve_MissingAndMalformedIssuesTogether_NoPolicy()
    {
        var both = new PolicyValidationResult(null,
        [
            new PolicyIssue(PolicyErrorCode.PolicyMalformed, IssueSeverity.Error, ""),
            new PolicyIssue(PolicyErrorCode.PolicyMissing, IssueSeverity.Error, ""),
        ]);

        var decision = ModeResolver.Resolve(both, CapApproved, Now);

        Assert.Equal(ModeReason.NoPolicy, decision.Reason);
    }

    [Fact]
    public void Resolve_PolicyPresentButResultFlaggedMissing_FailsClosedToNoPolicy()
    {
        var contradictory = new PolicyValidationResult(PolicyFactory.Active(),
            [new PolicyIssue(PolicyErrorCode.PolicyMissing, IssueSeverity.Error, "")]);

        var decision = ModeResolver.Resolve(contradictory, CapApproved, Now);

        Assert.Equal(PolicyMode.DiagnosticsOnly, decision.EffectiveMode);
        Assert.Equal(ModeReason.NoPolicy, decision.Reason);
    }

    // ===== ModeResolver: kill switch =====

    [Fact]
    public void Resolve_FileAndAdminKillSwitchBoth_KillSwitch()
    {
        var decision = ModeResolver.Resolve(Valid(PolicyFactory.Active(killSwitch: true)), new AdminOverrides(true, PolicyMode.ApprovedRoutes), Now);

        Assert.Equal(ModeReason.KillSwitch, decision.Reason);
    }

    [Fact]
    public void Resolve_AdminKillSwitchOnDiagnosticsOnlyPolicy_KillSwitchNotDiagnosticsOnlyConfigured()
    {
        var policy = PolicyFactory.Inert() with { KillSwitch = false };

        var decision = ModeResolver.Resolve(Valid(policy), new AdminOverrides(true, PolicyMode.ApprovedRoutes), Now);

        Assert.Equal(ModeReason.KillSwitch, decision.Reason);
    }

    [Fact]
    public void Resolve_AdminKillSwitchWithExpiredAuthorizationAndNoCap_KillSwitchStillWins()
    {
        var policy = PolicyFactory.Active(authorizationValidUntilUtc: Now.AddDays(-30));

        var decision = ModeResolver.Resolve(Valid(policy), new AdminOverrides(true, PolicyMode.DiagnosticsOnly), Now);

        Assert.Equal(ModeReason.KillSwitch, decision.Reason);
    }

    [Fact]
    public void Resolve_KillSwitchLifted_BackToApprovedWithoutStaleState()
    {
        var active = Valid(PolicyFactory.Active());

        var killed = ModeResolver.Resolve(active, new AdminOverrides(true, PolicyMode.ApprovedRoutes), Now);
        var lifted = ModeResolver.Resolve(active, CapApproved, Now);

        Assert.Equal(ModeReason.KillSwitch, killed.Reason);
        Assert.Equal(ModeReason.Approved, lifted.Reason);
    }

    // ===== ModeResolver: MaxMode cap =====

    [Fact]
    public void Resolve_UndefinedMaxModeValue_FailsClosedToModeCapped()
    {
        var admin = new AdminOverrides(false, (PolicyMode)99);

        var decision = ModeResolver.Resolve(Valid(PolicyFactory.Active()), admin, Now);

        Assert.Equal(PolicyMode.DiagnosticsOnly, decision.EffectiveMode);
        Assert.Equal(ModeReason.ModeCapped, decision.Reason);
    }

    [Fact]
    public void Resolve_NegativeMaxModeValue_FailsClosedToModeCapped()
    {
        var admin = new AdminOverrides(false, (PolicyMode)(-1));

        var decision = ModeResolver.Resolve(Valid(PolicyFactory.Active()), admin, Now);

        Assert.Equal(PolicyMode.DiagnosticsOnly, decision.EffectiveMode);
    }

    [Fact]
    public void Default_NoGpoKey_NoKillSwitchAndDiagnosticsOnlyCap()
    {
        Assert.False(AdminOverrides.Default.KillSwitch);
        Assert.Equal(PolicyMode.DiagnosticsOnly, AdminOverrides.Default.MaxMode);
        Assert.Equal(PolicyMode.DiagnosticsOnly, default(PolicyMode));
    }

    [Fact]
    public void Resolve_CapDiagnosticsOnlyOnValidActivePolicy_NeverApproved()
    {
        var decision = ModeResolver.Resolve(Valid(PolicyFactory.Active()), new AdminOverrides(false, PolicyMode.DiagnosticsOnly), Now);

        Assert.Equal(ModeReason.ModeCapped, decision.Reason);
        Assert.Equal(NtmStatusCode.NoApproval, decision.Code);
    }

    // ===== ModeResolver: expiry boundaries (FakeTimeProvider) =====

    [Fact]
    public void Resolve_ClockAdvancesAcrossValidUntil_ApprovedThenExpiredAtExactlyValidUntil()
    {
        var validUntil = Now.AddHours(1);
        var result = Valid(WithValidUntil(validUntil));
        var clock = new FakeTimeProvider(Now);

        var early = ModeResolver.Resolve(result, CapApproved, clock.GetUtcNow());
        clock.Advance(TimeSpan.FromHours(1) - TimeSpan.FromTicks(1));
        var oneTickBefore = ModeResolver.Resolve(result, CapApproved, clock.GetUtcNow());
        clock.Advance(TimeSpan.FromTicks(1));
        var exactly = ModeResolver.Resolve(result, CapApproved, clock.GetUtcNow());
        clock.Advance(TimeSpan.FromTicks(1));
        var oneTickAfter = ModeResolver.Resolve(result, CapApproved, clock.GetUtcNow());

        Assert.Equal(validUntil, clock.GetUtcNow() - TimeSpan.FromTicks(1));
        Assert.Equal(ModeReason.Approved, early.Reason);
        Assert.Equal(ModeReason.Approved, oneTickBefore.Reason);
        Assert.Equal(ModeReason.AuthorizationExpired, exactly.Reason);
        Assert.Equal(ModeReason.AuthorizationExpired, oneTickAfter.Reason);
    }

    [Fact]
    public void Resolve_ValidUntilInNonUtcOffsetEqualToNow_Expired()
    {
        var validUntil = Now.ToOffset(TimeSpan.FromHours(5.5));

        var decision = ModeResolver.Resolve(Valid(WithValidUntil(validUntil)), CapApproved, Now);

        Assert.Equal(ModeReason.AuthorizationExpired, decision.Reason);
    }

    [Fact]
    public void Resolve_NowInNonUtcOffsetOneTickBeforeValidUntil_Approved()
    {
        var validUntil = Now.AddMinutes(10);
        var nowLocal = validUntil.AddTicks(-1).ToOffset(TimeSpan.FromHours(-8));

        var decision = ModeResolver.Resolve(Valid(WithValidUntil(validUntil)), CapApproved, nowLocal);

        Assert.Equal(ModeReason.Approved, decision.Reason);
    }

    [Fact]
    public void Resolve_NowAtMaxValueAndValidUntilAtMaxValue_ExpiredWithoutOverflow()
    {
        var decision = ModeResolver.Resolve(Valid(WithValidUntil(DateTimeOffset.MaxValue)), CapApproved, DateTimeOffset.MaxValue);

        Assert.Equal(ModeReason.AuthorizationExpired, decision.Reason);
    }

    [Fact]
    public void Resolve_NowAtMinValueAndValidUntilMinValue_Expired()
    {
        var decision = ModeResolver.Resolve(Valid(WithValidUntil(DateTimeOffset.MinValue)), CapApproved, DateTimeOffset.MinValue);

        Assert.Equal(ModeReason.AuthorizationExpired, decision.Reason);
    }

    [Fact]
    public void Resolve_ValidUntilFarFuture_Approved()
    {
        var decision = ModeResolver.Resolve(Valid(WithValidUntil(DateTimeOffset.MaxValue)), CapApproved, Now);

        Assert.Equal(ModeReason.Approved, decision.Reason);
    }

    [Fact]
    public void Resolve_ClockWentBackwardsBeforeExpiry_ApprovedAgain()
    {
        var result = Valid(WithValidUntil(Now.AddHours(1)));

        var expired = ModeResolver.Resolve(result, CapApproved, Now.AddHours(2));
        var rewound = ModeResolver.Resolve(result, CapApproved, Now);

        Assert.Equal(ModeReason.AuthorizationExpired, expired.Reason);
        Assert.Equal(ModeReason.Approved, rewound.Reason);
    }

    [Fact]
    public void Resolve_DiagnosticsOnlyPolicyWithPastValidUntil_ReportsConfiguredNotExpired()
    {
        var inert = PolicyFactory.Inert() with { KillSwitch = false };
        var policy = inert with { Authorization = inert.Authorization with { ValidUntilUtc = Now.AddDays(-1) } };

        var decision = ModeResolver.Resolve(Valid(policy), CapApproved, Now);

        Assert.Equal(ModeReason.DiagnosticsOnlyConfigured, decision.Reason);
    }

    [Fact]
    public void Resolve_SamePolicyResolvedTwice_IsDeterministic()
    {
        var result = Valid(PolicyFactory.Active());

        Assert.Equal(ModeResolver.Resolve(result, CapApproved, Now), ModeResolver.Resolve(result, CapApproved, Now));
    }

    // ===== Real policy pipeline: source -> PolicyLoader -> ModeResolver =====

    [Fact]
    public void Pipeline_SourceNotFound_NoPolicy()
    {
        var result = PolicyLoader.Load(new PolicySourceData(PolicySourceStatus.NotFound, default, SignatureStatus.NotPresent), null, Now);

        var decision = ModeResolver.Resolve(result, CapApproved, Now);

        Assert.Equal(ModeReason.NoPolicy, decision.Reason);
        Assert.Equal(NtmStatusCode.NoApproval, decision.Code);
    }

    [Theory]
    [InlineData(PolicySourceStatus.Untrusted)]
    [InlineData(PolicySourceStatus.TooLarge)]
    [InlineData(PolicySourceStatus.ReadError)]
    public void Pipeline_UntrustedOrUnreadableSource_PolicyInvalidEvenWithValidBytes(PolicySourceStatus status)
    {
        var result = PolicyLoader.Load(new PolicySourceData(status, PolicyJson.Active(), SignatureStatus.NotPresent), null, Now);

        var decision = ModeResolver.Resolve(result, CapApproved, Now);

        Assert.Null(result.Policy);
        Assert.Equal(ModeReason.PolicyInvalid, decision.Reason);
        Assert.Equal(NtmStatusCode.PolicyInvalid, decision.Code);
    }

    [Fact]
    public void Pipeline_InvalidSignatureOverValidContent_PolicyInvalid()
    {
        var decision = ModeResolver.Resolve(Load(PolicyJson.Active(), SignatureStatus.Invalid), CapApproved, Now);

        Assert.Equal(ModeReason.PolicyInvalid, decision.Reason);
    }

    [Theory]
    [InlineData(SignatureStatus.NotPresent)]
    [InlineData(SignatureStatus.Valid)]
    public void Pipeline_ValidActivePolicy_ApprovedWhenCapAllows(SignatureStatus signature)
    {
        var decision = ModeResolver.Resolve(Load(PolicyJson.Active(), signature), CapApproved, Now);

        Assert.Equal(ModeReason.Approved, decision.Reason);
        Assert.Equal(PolicyMode.ApprovedRoutes, decision.EffectiveMode);
    }

    [Fact]
    public void Pipeline_ValidActivePolicyWithoutGpoCap_ModeCapped()
    {
        var decision = ModeResolver.Resolve(Load(PolicyJson.Active()), AdminOverrides.Default, Now);

        Assert.Equal(ModeReason.ModeCapped, decision.Reason);
    }

    [Fact]
    public void Pipeline_ApprovedRoutesRequestedButCapabilityNotApproved_PolicyInvalidAndNeverApproved()
    {
        var json = PolicyJson.Active().With("/authorization/approvedCapabilities", new JsonArray());

        var result = Load(json);
        var decision = ModeResolver.Resolve(result, CapApproved, Now);

        Assert.Null(result.Policy);
        Assert.Contains(result.Issues, i => i.Code == PolicyErrorCode.CapabilityMissing);
        Assert.Equal(PolicyMode.DiagnosticsOnly, decision.EffectiveMode);
        Assert.Equal(ModeReason.PolicyInvalid, decision.Reason);
    }

    [Fact]
    public void Pipeline_ApprovedRoutesWithoutValidUntil_PolicyInvalid()
    {
        var json = PolicyJson.Active().With("/authorization/validUntilUtc", null);

        var decision = ModeResolver.Resolve(Load(json), CapApproved, Now);

        Assert.Equal(ModeReason.PolicyInvalid, decision.Reason);
    }

    [Fact]
    public void Pipeline_KillSwitchInFileJson_KillSwitch()
    {
        var json = PolicyJson.Active().With("/killSwitch", JsonValue.Create(true));

        var decision = ModeResolver.Resolve(Load(json), CapApproved, Now);

        Assert.Equal(ModeReason.KillSwitch, decision.Reason);
    }

    [Fact]
    public void Pipeline_RevisionRolledBack_PolicyInvalid()
    {
        var accepted = new AcceptedRevision(PolicyFactory.DefaultPolicyId, 5, PolicyFactory.Sha256, Now.AddDays(-1));

        var result = Load(PolicyJson.Active(), lastAccepted: accepted);
        var decision = ModeResolver.Resolve(result, CapApproved, Now);

        Assert.Null(result.Policy);
        Assert.Equal(ModeReason.PolicyInvalid, decision.Reason);
    }

    [Fact]
    public void Pipeline_Spec91Example_StaysDiagnosticsOnlyWhateverTheGpoSays()
    {
        var result = Load(PolicyJson.Spec91());

        var decision = ModeResolver.Resolve(result, CapApproved, Now);

        Assert.Equal(PolicyMode.DiagnosticsOnly, decision.EffectiveMode);
        Assert.Equal(ModeReason.KillSwitch, decision.Reason);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("null")]
    public void Pipeline_HostileContent_PolicyInvalid(string content)
    {
        var result = Load(Encoding.UTF8.GetBytes(content));

        var decision = ModeResolver.Resolve(result, CapApproved, Now);

        Assert.Equal(ModeReason.PolicyInvalid, decision.Reason);
    }

    [Fact]
    public void Pipeline_AuthorizationExpiresAfterLoad_ResolverDowngradesWithoutReload()
    {
        var result = Load(PolicyJson.Active());
        var validUntil = result.Policy!.Authorization.ValidUntilUtc!.Value;

        var before = ModeResolver.Resolve(result, CapApproved, validUntil.AddTicks(-1));
        var at = ModeResolver.Resolve(result, CapApproved, validUntil);

        Assert.Equal(ModeReason.Approved, before.Reason);
        Assert.Equal(ModeReason.AuthorizationExpired, at.Reason);
    }

    // ===== G0Gate: argument and enum hardening =====

    [Fact]
    public void Evaluate_NullArguments_Throw()
    {
        Assert.Throws<ArgumentNullException>(() => G0Gate.Evaluate(null!, ConnectedVpn, Identified, LedgerState.Empty));
        Assert.Throws<ArgumentNullException>(() => G0Gate.Evaluate(ApprovedMode, null!, Identified, LedgerState.Empty));
        Assert.Throws<ArgumentNullException>(() => G0Gate.Evaluate(ApprovedMode, ConnectedVpn, null!, LedgerState.Empty));
        Assert.Throws<ArgumentNullException>(() => G0Gate.Evaluate(ApprovedMode, ConnectedVpn, Identified, null!));
    }

    [Fact]
    public void Evaluate_UndefinedModeReason_ThrowsInsteadOfOpening()
    {
        var hostile = new ModeDecision(PolicyMode.ApprovedRoutes, (ModeReason)99, NtmStatusCode.Ok);

        Assert.Throws<ArgumentOutOfRangeException>(() => Gate(hostile));
    }

    [Fact]
    public void Evaluate_CalledTwice_ReturnsIndependentBlockerLists()
    {
        var first = Gate(ApprovedMode, VpnAssessment.Unknown());
        var second = Gate(ApprovedMode, VpnAssessment.Unknown());

        Assert.NotSame(first.Blockers, second.Blockers);
        Assert.Equal(first.Blockers, second.Blockers);
    }

    // ===== G0Gate: mode blockers =====

    [Theory]
    [MemberData(nameof(BlockingReasons))]
    public void Evaluate_EachBlockingModeReasonWithEverythingElseFailing_ListsAllFiveFollowingBlockersInOrder(ModeReason reason)
    {
        var mode = new ModeDecision(PolicyMode.DiagnosticsOnly, reason, NtmStatusCode.NoApproval);

        var decision = Gate(mode, VpnAssessment.Unknown(), Unidentified, Latched with { Healthy = false });

        Assert.False(decision.IsOpen);
        Assert.Equal(
            [BlockerFor(reason), GateBlocker.VpnStateUnknown, GateBlocker.NetworkNotIdentified, GateBlocker.ConflictLatched, GateBlocker.JournalUnhealthy],
            decision.Blockers);
        Assert.Equal(NtmStatusCode.NoApproval, decision.Code);
    }

    [Theory]
    [MemberData(nameof(BlockingReasons))]
    public void Evaluate_BlockingModeReasonWithEverythingElseHealthy_ExactlyOneBlocker(ModeReason reason)
    {
        var mode = new ModeDecision(PolicyMode.DiagnosticsOnly, reason, NtmStatusCode.NoApproval);

        var decision = Gate(mode);

        Assert.Equal([BlockerFor(reason)], decision.Blockers);
    }

    [Fact]
    public void Evaluate_ModeCodeIsPassedThroughForPolicyInvalid_EvenWhenLaterBlockersHaveOtherCodes()
    {
        var mode = new ModeDecision(PolicyMode.DiagnosticsOnly, ModeReason.PolicyInvalid, NtmStatusCode.PolicyInvalid);

        var decision = Gate(mode, VpnAssessment.Unknown(), ledger: Latched with { Healthy = false });

        Assert.Equal(NtmStatusCode.PolicyInvalid, decision.Code);
    }

    [Fact]
    public void Evaluate_ApprovedModeReasonButEverythingElseFails_NoModeBlockerListed()
    {
        var decision = Gate(ApprovedMode, VpnAssessment.Unknown(), Unidentified, Latched with { Healthy = false });

        Assert.Equal(
            [GateBlocker.VpnStateUnknown, GateBlocker.NetworkNotIdentified, GateBlocker.ConflictLatched, GateBlocker.JournalUnhealthy],
            decision.Blockers);
        Assert.Equal(NtmStatusCode.VpnStateUnknown, decision.Code);
    }

    [Fact]
    public void Evaluate_EveryConditionFails_NeverEmitsExceptionRejected()
    {
        var mode = new ModeDecision(PolicyMode.DiagnosticsOnly, ModeReason.KillSwitch, NtmStatusCode.NoApproval);

        var decision = Gate(mode, VpnAssessment.Unknown(), Unidentified, Latched with { Healthy = false });

        Assert.DoesNotContain(GateBlocker.ExceptionRejected, decision.Blockers);
    }

    // ===== G0Gate: VPN (FR-10, SPEC 7.2) =====

    [Theory]
    [InlineData(Confidence.Low)]
    [InlineData(Confidence.Medium)]
    [InlineData(Confidence.High)]
    public void Evaluate_VpnUnknownAtAnyConfidence_BlocksWithVpnStateUnknownOnly(Confidence confidence)
    {
        var vpn = new VpnAssessment(VpnState.Unknown, confidence, [], []);

        var decision = Gate(ApprovedMode, vpn);

        Assert.Equal([GateBlocker.VpnStateUnknown], decision.Blockers);
        Assert.Equal(NtmStatusCode.VpnStateUnknown, decision.Code);
    }

    [Theory]
    [InlineData(Confidence.Low)]
    [InlineData(Confidence.Medium)]
    [InlineData(Confidence.High)]
    public void Evaluate_VpnDisconnectedAtAnyConfidence_BlocksWithVpnNotConnectedOnly(Confidence confidence)
    {
        var vpn = new VpnAssessment(VpnState.Disconnected, confidence, [], []);

        var decision = Gate(ApprovedMode, vpn);

        Assert.Equal([GateBlocker.VpnNotConnected], decision.Blockers);
        Assert.Equal(NtmStatusCode.NoApproval, decision.Code);
    }

    [Theory]
    [InlineData(Confidence.Medium)]
    [InlineData(Confidence.High)]
    public void Evaluate_VpnConnectedWithMediumOrHighConfidence_Opens(Confidence confidence)
    {
        var vpn = new VpnAssessment(VpnState.Connected, confidence, [], []);

        var decision = Gate(ApprovedMode, vpn);

        Assert.True(decision.IsOpen);
    }

    [Fact]
    public void Evaluate_UnknownVpnWithCandidateInterfacesAndEvidence_StillBlocked()
    {
        var vpn = new VpnAssessment(VpnState.Unknown, Confidence.Low, [VpnEvidence.MultipleCandidates, VpnEvidence.RouteTie],
            [Guid.NewGuid(), Guid.NewGuid()]);

        var decision = Gate(ApprovedMode, vpn);

        Assert.False(decision.IsOpen);
        Assert.Equal([GateBlocker.VpnStateUnknown], decision.Blockers);
    }

    [Fact]
    public void Evaluate_UndefinedVpnState_FailsClosed()
    {
        var vpn = new VpnAssessment((VpnState)42, Confidence.High, [], []);

        var decision = Gate(ApprovedMode, vpn);

        Assert.False(decision.IsOpen);
    }

    [Fact]
    public void Evaluate_DefaultVpnState_IsUnknownAndBlocks()
    {
        var vpn = new VpnAssessment(default, default, [], []);

        var decision = Gate(ApprovedMode, vpn);

        Assert.Equal([GateBlocker.VpnStateUnknown], decision.Blockers);
    }

    [Fact]
    public void Evaluate_VpnUnknownAndUnhealthyLedger_CodeIsVpnStateUnknownNotRollbackIncomplete()
    {
        var decision = Gate(ApprovedMode, VpnAssessment.Unknown(), ledger: LedgerState.Empty with { Healthy = false });

        Assert.Equal([GateBlocker.VpnStateUnknown, GateBlocker.JournalUnhealthy], decision.Blockers);
        Assert.Equal(NtmStatusCode.VpnStateUnknown, decision.Code);
    }

    // ===== G0Gate: network identity (SPEC 7.3) =====

    [Fact]
    public void Evaluate_OneConfirmedAmongSeveralUnconfirmedInterfaces_Opens()
    {
        var other = Guid.NewGuid();
        var identity = new NetworkIdentityResult(
        [
            new InterfaceIdentityCheck(other, false, [IdentityFinding.CategoryUnknown]),
            new InterfaceIdentityCheck(InterfaceId, true, []),
        ]);

        var decision = Gate(ApprovedMode, identity: identity);

        Assert.True(decision.IsOpen);
    }

    [Fact]
    public void Evaluate_ManyUnconfirmedInterfaces_SingleNetworkNotIdentifiedBlocker()
    {
        var identity = new NetworkIdentityResult(
        [
            new InterfaceIdentityCheck(Guid.NewGuid(), false, [IdentityFinding.InterfaceAbsent]),
            new InterfaceIdentityCheck(Guid.NewGuid(), false, [IdentityFinding.CategoryNotAllowed, IdentityFinding.DnsSuffixMismatch]),
            new InterfaceIdentityCheck(Guid.NewGuid(), false, [IdentityFinding.IsVpnAdapter]),
        ]);

        var decision = Gate(ApprovedMode, identity: identity);

        Assert.Equal([GateBlocker.NetworkNotIdentified], decision.Blockers);
    }

    [Fact]
    public void Evaluate_NetworkNotIdentifiedAndLatched_CodeIsNoApprovalFromFirstBlocker()
    {
        var decision = Gate(ApprovedMode, identity: Unidentified, ledger: Latched);

        Assert.Equal([GateBlocker.NetworkNotIdentified, GateBlocker.ConflictLatched], decision.Blockers);
        Assert.Equal(NtmStatusCode.NoApproval, decision.Code);
    }

    [Fact]
    public void Evaluate_RealEvaluatorPrivateNetwork_GateClosedNetworkNotIdentified()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("Ethernet", InterfaceId)
            .Address("203.0.113.10/24").Gateway("203.0.113.1").DnsSuffix(PolicyFactory.DnsSuffix)
            .Category(NetworkCategory.Private)
            .Build();
        var identity = NetworkIdentityEvaluator.Evaluate(snapshot, PolicyFactory.Active());

        var decision = Gate(ApprovedMode, identity: identity);

        Assert.Equal([GateBlocker.NetworkNotIdentified], decision.Blockers);
    }

    [Fact]
    public void Evaluate_RealEvaluatorDomainNetwork_GateOpen()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("Ethernet", InterfaceId)
            .Address("203.0.113.10/24").Gateway("203.0.113.1").DnsSuffix(PolicyFactory.DnsSuffix)
            .Category(NetworkCategory.DomainAuthenticated)
            .Build();
        var identity = NetworkIdentityEvaluator.Evaluate(snapshot, PolicyFactory.Active());

        var decision = Gate(ApprovedMode, identity: identity);

        Assert.True(decision.IsOpen);
    }

    [Fact]
    public void Evaluate_RealEvaluatorInterfaceAbsent_GateClosedNetworkNotIdentified()
    {
        var snapshot = new SnapshotBuilder().Interface("Other", Guid.NewGuid()).Address("203.0.113.10/24").Build();
        var identity = NetworkIdentityEvaluator.Evaluate(snapshot, PolicyFactory.Active());

        var decision = Gate(ApprovedMode, identity: identity);

        Assert.Equal([GateBlocker.NetworkNotIdentified], decision.Blockers);
    }

    // ===== G0Gate: ledger =====

    [Fact]
    public void Evaluate_LatchWithOtherCodeInside_GateCodeIsStillRouteConflict()
    {
        var ledger = LedgerState.Empty with { Latch = new ConflictLatch(Now, NtmStatusCode.RollbackIncomplete, null, 0) };

        var decision = Gate(ApprovedMode, ledger: ledger);

        Assert.Equal([GateBlocker.ConflictLatched], decision.Blockers);
        Assert.Equal(NtmStatusCode.RouteConflict, decision.Code);
    }

    [Fact]
    public void Evaluate_LatchedButHealthy_OnlyConflictLatched()
    {
        var decision = Gate(ApprovedMode, ledger: Latched);

        Assert.Equal([GateBlocker.ConflictLatched], decision.Blockers);
    }

    [Fact]
    public void Evaluate_UnhealthyWithoutLatch_OnlyJournalUnhealthyWithRollbackIncompleteCode()
    {
        var decision = Gate(ApprovedMode, ledger: LedgerState.Empty with { Healthy = false });

        Assert.Equal([GateBlocker.JournalUnhealthy], decision.Blockers);
        Assert.Equal(NtmStatusCode.RollbackIncomplete, decision.Code);
    }

    [Fact]
    public void Evaluate_LatchedAndUnhealthy_BothReportedCodeFromLatch()
    {
        var decision = Gate(ApprovedMode, ledger: Latched with { Healthy = false });

        Assert.Equal([GateBlocker.ConflictLatched, GateBlocker.JournalUnhealthy], decision.Blockers);
        Assert.Equal(NtmStatusCode.RouteConflict, decision.Code);
    }

    [Fact]
    public void Evaluate_LatchCleared_GateOpensAgain()
    {
        var closed = Gate(ApprovedMode, ledger: Latched);
        var reopened = Gate(ApprovedMode, ledger: Latched with { Latch = null });

        Assert.False(closed.IsOpen);
        Assert.True(reopened.IsOpen);
    }

    // ===== End to end: policy source -> ModeResolver -> G0Gate =====

    [Fact]
    public void EndToEnd_GpoKillSwitchOverValidFilePolicy_GateClosedByKillSwitchOnly()
    {
        var mode = ModeResolver.Resolve(Load(PolicyJson.Active()), new AdminOverrides(true, PolicyMode.ApprovedRoutes), Now);

        var decision = Gate(mode);

        Assert.Equal([GateBlocker.KillSwitch], decision.Blockers);
        Assert.Equal(NtmStatusCode.NoApproval, decision.Code);
    }

    [Fact]
    public void EndToEnd_NoGpoKeyAtAll_GateClosedByModeCappedOnly()
    {
        var mode = ModeResolver.Resolve(Load(PolicyJson.Active()), AdminOverrides.Default, Now);

        Assert.Equal([GateBlocker.ModeCapped], Gate(mode).Blockers);
    }

    [Fact]
    public void EndToEnd_MissingPolicyAndUnknownVpn_BothBlockersReportedNoPolicyFirst()
    {
        var mode = ModeResolver.Resolve(null, CapApproved, Now);

        var decision = Gate(mode, VpnAssessment.Unknown(VpnEvidence.SnapshotIncomplete));

        Assert.Equal([GateBlocker.NoPolicy, GateBlocker.VpnStateUnknown], decision.Blockers);
        Assert.Equal(NtmStatusCode.NoApproval, decision.Code);
    }

    [Fact]
    public void EndToEnd_InvalidPolicyAndLatched_PolicyInvalidCodeWins()
    {
        var mode = ModeResolver.Resolve(Malformed(), CapApproved, Now);

        var decision = Gate(mode, ledger: Latched);

        Assert.Equal([GateBlocker.PolicyInvalid, GateBlocker.ConflictLatched], decision.Blockers);
        Assert.Equal(NtmStatusCode.PolicyInvalid, decision.Code);
    }

    [Fact]
    public void EndToEnd_AuthorizationExpiresWhileEverythingElseHolds_GateOpenThenClosedAtExactExpiry()
    {
        var result = Valid(WithValidUntil(Now.AddMinutes(5)));
        var clock = new FakeTimeProvider(Now);

        var open = Gate(ModeResolver.Resolve(result, CapApproved, clock.GetUtcNow()));
        clock.Advance(TimeSpan.FromMinutes(5) - TimeSpan.FromTicks(1));
        var stillOpen = Gate(ModeResolver.Resolve(result, CapApproved, clock.GetUtcNow()));
        clock.Advance(TimeSpan.FromTicks(1));
        var closed = Gate(ModeResolver.Resolve(result, CapApproved, clock.GetUtcNow()));

        Assert.True(open.IsOpen);
        Assert.True(stillOpen.IsOpen);
        Assert.False(closed.IsOpen);
        Assert.Equal([GateBlocker.AuthorizationExpired], closed.Blockers);
    }

    [Fact]
    public void EndToEnd_RealVpnAssessorOnIncompleteSnapshot_GateClosedVpnStateUnknown()
    {
        var snapshot = new SnapshotBuilder()
            .Interface("Ethernet", InterfaceId).Address("203.0.113.10/24").Gateway("203.0.113.1")
            .Incomplete("ROUTES")
            .Build();
        var vpn = new VpnAssessor(VpnIdentity.From(PolicyFactory.Active())).Assess(snapshot);
        var mode = ModeResolver.Resolve(Valid(PolicyFactory.Active()), CapApproved, Now);

        var decision = Gate(mode, vpn);

        Assert.Equal(VpnState.Unknown, vpn.State);
        Assert.Equal([GateBlocker.VpnStateUnknown], decision.Blockers);
        Assert.Equal(NtmStatusCode.VpnStateUnknown, decision.Code);
    }

    [Fact]
    public void EndToEnd_AllConditionsHold_GateOpenWithOk()
    {
        var mode = ModeResolver.Resolve(Load(PolicyJson.Active()), CapApproved, Now);

        var decision = Gate(mode);

        Assert.True(decision.IsOpen);
        Assert.Empty(decision.Blockers);
        Assert.Equal(NtmStatusCode.Ok, decision.Code);
    }
}
