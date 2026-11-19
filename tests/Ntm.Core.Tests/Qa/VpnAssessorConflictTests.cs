using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Tests.TestKit;
using Ntm.Core.Vpn;

namespace Ntm.Core.Tests.Qa;

// QA hardening of FR-02 (SPEC 7.2, ARCHITECTURE 5.1): conflicting or partial signals must degrade to Unknown/Low, High needs the approved
// adapter up with a real IPv4 address plus Y-prefix routing evidence, and the result is a pure function of the snapshot.
// Fixtures: physical X network 203.0.113.0/24 (default route, effective metric 50), protected Y prefix 198.51.100.0/24 (PolicyFactory).
// The snapshot is captured at 08:00 UTC and every route is 60 minutes old (added 07:00).
public class VpnAssessorConflictTests
{
    private const string ServiceName = "PulseSecureService";
    private const string TunnelName = "Ivanti Secure Access";
    private const string SecondPrefix = "192.0.2.0/24";

    private static readonly DateTimeOffset Captured = SnapshotBuilder.DefaultCapturedUtc;
    private static readonly DateTimeOffset AfterRoutes = Captured.AddMinutes(-30);
    private static readonly ulong PhysicalLuid = SnapshotBuilder.LuidOf(1);
    private static readonly ulong TunnelLuid = SnapshotBuilder.LuidOf(2);
    private static readonly Guid UnlistedTunnelId = new("a1b2c3d4-0000-4000-8000-0000000000ff");

    private static readonly VpnIdentity Identity = VpnIdentity.From(PolicyFactory.Active());

    // Codes that explain why a state is Unknown; they must precede the facts in the evidence list.
    private static readonly VpnEvidence[] ConflictCodes =
    [
        VpnEvidence.MultipleCandidates, VpnEvidence.RouteConflictPrefix, VpnEvidence.RouteTie, VpnEvidence.TransitionApipa,
        VpnEvidence.UnlistedTunnelOrStaleRoutes, VpnEvidence.ServiceMismatch, VpnEvidence.SuspendedSuspected, VpnEvidence.EventStateMismatch,
    ];

    private static readonly VpnEvidence[] HeadlineCodes = [.. ConflictCodes, VpnEvidence.PartialPositive, VpnEvidence.Fallthrough];

    private static VpnAssessment Assess(NetworkSnapshot snapshot, VpnIdentity? identity = null) =>
        new VpnAssessor(identity ?? Identity).Assess(snapshot);

    // ---------------------------------------------------------------------------------------------------------------------
    // Identity: no policy identity, no guessing
    // ---------------------------------------------------------------------------------------------------------------------

    [Fact]
    public void Assess_NullSnapshot_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new VpnAssessor(Identity).Assess(null!));
    }

    [Fact]
    public void ServiceNameOnlyIdentity_IsNotConfigured_UnknownEvenWithRunningServiceAndPerfectTunnel()
    {
        var identity = new VpnIdentity([], [], [ServiceName], []);
        var snapshot = FullTunnel().VendorService(ServiceName, VendorServiceState.Running).VendorEvent(301, AfterRoutes).Build();

        var assessment = Assess(snapshot, identity);

        Assert.False(identity.IsConfigured);
        AssertUnknown(assessment, VpnEvidence.PolicyNoVpnIdentity);
        Assert.Empty(assessment.CandidateInterfaceIds);
    }

    [Fact]
    public void NoIdentity_IncompleteSnapshot_ReportsSnapshotIncompleteOnly()
    {
        var assessment = Assess(FullTunnel().Incomplete("ROUTES").Build(), VpnIdentity.None);

        AssertUnknown(assessment);
        Assert.Equal(new[] { VpnEvidence.SnapshotIncomplete }, assessment.Evidence);
    }

    [Fact]
    public void IncompleteSnapshot_PerfectTunnel_NoCandidatesAndOnlyIncompleteEvidence()
    {
        var snapshot = FullTunnel().VendorService(ServiceName, VendorServiceState.Running).Incomplete("ROUTES", "NRPT").Build();

        var assessment = Assess(snapshot);

        AssertUnknown(assessment);
        Assert.Equal(new[] { VpnEvidence.SnapshotIncomplete }, assessment.Evidence);
        Assert.Empty(assessment.CandidateInterfaceIds);
    }

    [Fact]
    public void PrefixOnlyIdentity_TunnelLikeAdapterOwnsYRoute_IsNeverConnected()
    {
        // The policy lists no adapter and no description: an adapter that merely looks like Ivanti is not trusted.
        var identity = new VpnIdentity([], [], [], Identity.TunnelPrefixes);
        var snapshot = Tunnel(Physical(), id: UnlistedTunnelId).Dns("198.51.100.53")
            .Route("0.0.0.0/0", "198.51.100.1").Route("198.51.100.0/24").Build();

        var assessment = Assess(snapshot, identity);

        AssertUnknown(assessment, VpnEvidence.UnlistedTunnelOrStaleRoutes, VpnEvidence.IdentNone);
        Assert.Empty(assessment.CandidateInterfaceIds);
    }

    [Theory]
    [InlineData("Ivanti Secure Access #2")]
    [InlineData(" Ivanti Secure Access")]
    [InlineData("Ivanti Secure Access ")]
    [InlineData("Ivanti Secure")]
    [InlineData("")]
    public void DescriptionNearMatch_IsNotACandidate(string description)
    {
        var identity = new VpnIdentity([], [TunnelName], [], Identity.TunnelPrefixes);
        var snapshot = Tunnel(Physical(), id: SnapshotBuilder.IdOf(9)).Description(description)
            .Dns("198.51.100.53").Route("198.51.100.0/24").Build();

        var assessment = Assess(snapshot, identity);

        Assert.NotEqual(VpnState.Connected, assessment.State);
        Assert.Empty(assessment.CandidateInterfaceIds);
        Assert.Contains(VpnEvidence.IdentNone, assessment.Evidence);
    }

    [Fact]
    public void DescriptionOnlyIdentity_EverythingCorroborated_NeverHigh()
    {
        var identity = new VpnIdentity([], [TunnelName], [], Identity.TunnelPrefixes);
        var snapshot = Tunnel(Physical(), id: SnapshotBuilder.IdOf(9)).Dns("198.51.100.53")
            .Route("0.0.0.0/0", "198.51.100.1").Route("198.51.100.0/24")
            .VendorService(ServiceName, VendorServiceState.Running).VendorEvent(301, AfterRoutes).Build();

        var assessment = Assess(snapshot, identity);

        Assert.Equal(VpnState.Connected, assessment.State);
        Assert.Equal(Confidence.Medium, assessment.Confidence);
        Assert.DoesNotContain(VpnEvidence.IdentApproved, assessment.Evidence);
    }

    // ---------------------------------------------------------------------------------------------------------------------
    // A single signal never yields Connected
    // ---------------------------------------------------------------------------------------------------------------------
    [Theory]
    [InlineData("none")]
    [InlineData("service")]
    [InlineData("event")]
    [InlineData("dns")]
    public void ApprovedAdapterUp_NoRouteReachesYPrefix_NeverConnected(string corroborator)
    {
        var builder = corroborator == "dns" ? Tunnel(PhysicalNoDefault()).Dns("198.51.100.53") : Tunnel(PhysicalNoDefault());
        var snapshot = corroborator switch
        {
            "service" => builder.VendorService(ServiceName, VendorServiceState.Running).Build(),
            "event" => builder.VendorEvent(301, AfterRoutes).Build(),
            _ => builder.Build(),
        };

        var assessment = Assess(snapshot);

        AssertUnknown(assessment, VpnEvidence.PartialPositive, VpnEvidence.NoTunnelRoutes, VpnEvidence.LinkUp);
    }

    [Theory]
    [InlineData("none")]
    [InlineData("service")]
    [InlineData("event")]
    public void ApprovedAdapterUp_YPrefixFallsToPhysicalDefaultRoute_NeverConnected(string corroborator)
    {
        var builder = Tunnel(Physical()).Dns("198.51.100.53");
        var snapshot = corroborator switch
        {
            "service" => builder.VendorService(ServiceName, VendorServiceState.Running).Build(),
            "event" => builder.VendorEvent(301, AfterRoutes).Build(),
            _ => builder.Build(),
        };

        var assessment = Assess(snapshot);

        AssertUnknown(assessment, VpnEvidence.RouteConflictPrefix, VpnEvidence.RouteProtectedNotViaVpn, VpnEvidence.NoTunnelRoutes);
    }

    [Theory]
    [InlineData("none")]
    [InlineData("service")]
    [InlineData("event")]
    public void DefaultRouteOnApprovedAdapter_WithoutExplicitYRoute_IsNotYRoutingEvidence(string corroborator)
    {
        // The Y network address resolves through the default route the approved adapter owns, but a default route alone proves nothing
        // about the Y prefix (SPEC 7.2): F1 is not a hit, and F2 needs DNS in the tunnel prefix (F3), which this adapter does not have.
        var builder = Tunnel(Physical()).Route("0.0.0.0/0", "198.51.100.1");
        var snapshot = corroborator switch
        {
            "service" => builder.VendorService(ServiceName, VendorServiceState.Running).Build(),
            "event" => builder.VendorEvent(300, AfterRoutes).Build(),
            _ => builder.Build(),
        };

        var assessment = Assess(snapshot);

        AssertUnknown(assessment, VpnEvidence.PartialPositive);
        Assert.Contains(VpnEvidence.IdentApproved, assessment.Evidence);
        Assert.Contains(VpnEvidence.LinkUp, assessment.Evidence);
        Assert.Contains(VpnEvidence.RouteDefaultViaVpn, assessment.Evidence);
        Assert.DoesNotContain(VpnEvidence.RouteProtectedViaVpn, assessment.Evidence);
    }

    [Fact]
    public void DefaultRouteOnUnlistedTunnel_WhileApprovedAdapterUpWithoutRoutes_NeverConnected()
    {
        var snapshot = Tunnel(PhysicalNoDefault()).Dns("198.51.100.53")
            .Interface("Other VPN", UnlistedTunnelId).IfType(131).Address("192.0.2.9/24").Ipv4(metric: 1)
            .Route("0.0.0.0/0", "192.0.2.1").VendorService(ServiceName, VendorServiceState.Running).Build();

        var assessment = Assess(snapshot);

        AssertUnknown(assessment, VpnEvidence.RouteConflictPrefix, VpnEvidence.RouteProtectedNotViaVpn);
    }

    [Fact]
    public void DisableDefaultRoutes_OnApprovedAdapter_DefaultRouteDoesNotCount()
    {
        var snapshot = Tunnel(Physical()).Ipv4(metric: 1, disableDefaultRoutes: true)
            .Route("0.0.0.0/0", "198.51.100.1").Route("198.51.100.0/24").Build();

        var assessment = Assess(snapshot);

        Assert.Equal(VpnState.Connected, assessment.State);
        Assert.DoesNotContain(VpnEvidence.RouteDefaultViaVpn, assessment.Evidence);
        Assert.DoesNotContain(VpnEvidence.RouteHalfPairViaVpn, assessment.Evidence);
    }

    [Fact]
    public void ServiceRunningUnderOtherName_IsNotCorroboration()
    {
        var snapshot = Tunnel(Physical()).Route("198.51.100.0/24").VendorService("SomeOtherVpnService", VendorServiceState.Running).Build();

        var assessment = Assess(snapshot);

        Assert.Equal(VpnState.Connected, assessment.State);
        Assert.Equal(Confidence.Medium, assessment.Confidence);
        Assert.Contains(VpnEvidence.SvcUnavailable, assessment.Evidence);
        Assert.DoesNotContain(VpnEvidence.SvcRunning, assessment.Evidence);
    }

    [Fact]
    public void ServiceName_MatchIsCaseInsensitive()
    {
        var snapshot = Tunnel(Physical()).Route("198.51.100.0/24").VendorService("pulsesecureservice", VendorServiceState.Running).Build();

        var assessment = Assess(snapshot);

        Assert.Equal(VpnState.Connected, assessment.State);
        Assert.Equal(Confidence.High, assessment.Confidence);
        Assert.Contains(VpnEvidence.SvcRunning, assessment.Evidence);
    }

    [Theory]
    [InlineData("ipv6")]
    [InlineData("outside-prefix")]
    [InlineData("physical-adapter")]
    public void DnsServer_NotOnTheTunnelPrefix_DoesNotCorroborate(string kind)
    {
        var physical = kind == "physical-adapter" ? Physical().Dns("198.51.100.53") : Physical();
        var tunnel = Tunnel(physical).Route("198.51.100.0/24");
        var snapshot = kind switch
        {
            "ipv6" => tunnel.Dns("2001:db8::53").Build(),
            "outside-prefix" => tunnel.Dns("198.51.101.53", "198.51.99.53").Build(),
            _ => tunnel.Build(),
        };

        var assessment = Assess(snapshot);

        Assert.Equal(VpnState.Connected, assessment.State);
        Assert.Equal(Confidence.Medium, assessment.Confidence);
        Assert.DoesNotContain(VpnEvidence.DnsInTunnelPrefix, assessment.Evidence);
    }

    // ---------------------------------------------------------------------------------------------------------------------
    // Adapter state and addresses
    // ---------------------------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData(OperStatus.Down)]
    [InlineData(OperStatus.Dormant)]
    [InlineData(OperStatus.LowerLayerDown)]
    [InlineData(OperStatus.NotPresent)]
    [InlineData(OperStatus.Testing)]
    [InlineData(OperStatus.Unknown)]
    public void ApprovedAdapter_NotOperationallyUp_NeverConnected_Disconnected(OperStatus status)
    {
        var assessment = Assess(FullTunnel().Status(status).Build());

        Assert.Equal(VpnState.Disconnected, assessment.State);
        Assert.Contains(VpnEvidence.LinkDown, assessment.Evidence);
        Assert.DoesNotContain(VpnEvidence.LinkUp, assessment.Evidence);
        Assert.DoesNotContain(VpnEvidence.RouteProtectedViaVpn, assessment.Evidence);
    }

    [Theory]
    [InlineData("169.254.0.1/16")]
    [InlineData("169.254.255.254/16")]
    public void ApipaOnlyApprovedAdapter_WithYRoutes_TransitionUnknown(string apipa)
    {
        var snapshot = FullTunnelAt(apipa).VendorService(ServiceName, VendorServiceState.Running).Build();

        var assessment = Assess(snapshot);

        AssertUnknown(assessment, VpnEvidence.TransitionApipa);
        Assert.DoesNotContain(VpnEvidence.LinkUp, assessment.Evidence);
    }

    [Theory]
    [InlineData("169.253.255.255/16")]
    [InlineData("169.255.0.1/16")]
    public void AddressJustOutsideApipaRange_IsAUsableAddress(string address)
    {
        var assessment = Assess(Tunnel(Physical(), address).Route("198.51.100.0/24").Build());

        Assert.Equal(VpnState.Connected, assessment.State);
        Assert.DoesNotContain(VpnEvidence.TransitionApipa, assessment.Evidence);
    }

    [Fact]
    public void ApipaPlusRealAddress_IsNotATransition()
    {
        var snapshot = Tunnel(Physical()).Address("169.254.7.9/16").Route("198.51.100.0/24").Build();

        var assessment = Assess(snapshot);

        Assert.Equal(VpnState.Connected, assessment.State);
        Assert.DoesNotContain(VpnEvidence.TransitionApipa, assessment.Evidence);
    }

    [Fact]
    public void ApipaOnDownApprovedAdapter_IsNotATransition_Disconnected()
    {
        var snapshot = Tunnel(Physical(), "169.254.7.9/16").Status(OperStatus.Down).Build();

        var assessment = Assess(snapshot);

        Assert.Equal(VpnState.Disconnected, assessment.State);
        Assert.DoesNotContain(VpnEvidence.TransitionApipa, assessment.Evidence);
    }

    [Theory]
    [InlineData("127.0.0.1/8")]
    [InlineData("2001:db8::5/64")]
    public void ApprovedAdapter_OnlyLoopbackOrIpv6Address_IsNotUp(string address)
    {
        var assessment = Assess(Tunnel(Physical(), address).Build());

        Assert.Equal(VpnState.Disconnected, assessment.State);
        Assert.Contains(VpnEvidence.LinkDown, assessment.Evidence);
        Assert.DoesNotContain(VpnEvidence.LinkUp, assessment.Evidence);
    }

    [Theory]
    [InlineData("127.0.0.1/8")]
    [InlineData("2001:db8::5/64")]
    public void ApprovedAdapter_OnlyLoopbackOrIpv6Address_WithYRoutes_Unknown(string address)
    {
        var assessment = Assess(FullTunnelAt(address).Build());

        AssertUnknown(assessment, VpnEvidence.UnlistedTunnelOrStaleRoutes);
    }

    // ---------------------------------------------------------------------------------------------------------------------
    // Routes through other adapters
    // ---------------------------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData(48u, VpnState.Connected, VpnEvidence.RouteProtectedViaVpn)]
    [InlineData(49u, VpnState.Unknown, VpnEvidence.RouteTie)]
    [InlineData(50u, VpnState.Unknown, VpnEvidence.RouteConflictPrefix)]
    public void YPrefix_SamePrefixLength_TunnelMetricBoundary(uint tunnelRouteMetric, VpnState expected, VpnEvidence code)
    {
        // Physical reaches the Y prefix at 0 + 50; the tunnel at metric + 1.
        var snapshot = Tunnel(Physical().Route("198.51.100.0/24", "203.0.113.1")).Route("198.51.100.0/24", metric: tunnelRouteMetric).Build();

        var assessment = Assess(snapshot);

        Assert.Equal(expected, assessment.State);
        Assert.Contains(code, assessment.Evidence);
    }

    [Fact]
    public void YPrefixViaUnlistedTunnel_WhileApprovedAdapterUp_Unknown()
    {
        var snapshot = Tunnel(Physical()).Route("0.0.0.0/0", "198.51.100.1")
            .Interface("Other VPN", UnlistedTunnelId).IfType(131).Address("192.0.2.9/24").Ipv4(metric: 1)
            .Route("198.51.100.0/24").Build();

        var assessment = Assess(snapshot);

        AssertUnknown(assessment, VpnEvidence.RouteConflictPrefix, VpnEvidence.RouteProtectedNotViaVpn);
    }

    [Fact]
    public void ApprovedAdapterDown_UnlistedTunnelUpOwnsYRoute_Unknown()
    {
        var snapshot = Tunnel(Physical()).Status(OperStatus.Down)
            .Interface("Other VPN", UnlistedTunnelId).IfType(131).Address("192.0.2.9/24").Ipv4(metric: 1)
            .Route("198.51.100.0/24").Build();

        var assessment = Assess(snapshot);

        AssertUnknown(assessment, VpnEvidence.UnlistedTunnelOrStaleRoutes);
        Assert.NotEqual(VpnState.Disconnected, assessment.State);
    }

    [Fact]
    public void TwoProtectedPrefixes_OneViaTunnelOneViaPhysical_Unknown()
    {
        var identity = Identity with { TunnelPrefixes = [.. Identity.TunnelPrefixes, Cidr.Parse(SecondPrefix)] };
        var snapshot = Tunnel(Physical().Route(SecondPrefix, "203.0.113.1")).Dns("198.51.100.53")
            .Route("198.51.100.0/24").VendorService(ServiceName, VendorServiceState.Running).Build();

        var assessment = Assess(snapshot, identity);

        AssertUnknown(assessment, VpnEvidence.RouteConflictPrefix, VpnEvidence.RouteProtectedViaVpn, VpnEvidence.RouteProtectedNotViaVpn);
    }

    [Fact]
    public void TwoProtectedPrefixes_OneUnrouted_NeverConnected()
    {
        var identity = Identity with { TunnelPrefixes = [.. Identity.TunnelPrefixes, Cidr.Parse(SecondPrefix)] };
        var snapshot = Tunnel(PhysicalNoDefault()).Dns("198.51.100.53").Route("198.51.100.0/24")
            .VendorService(ServiceName, VendorServiceState.Running).VendorEvent(301, AfterRoutes).Build();

        var assessment = Assess(snapshot, identity);

        AssertUnknown(assessment, VpnEvidence.PartialPositive);
    }

    // ---------------------------------------------------------------------------------------------------------------------
    // Several conflicting signals at once
    // ---------------------------------------------------------------------------------------------------------------------

    [Fact]
    public void ManyConflicts_AllCodesReported_ConflictsBeforeFacts()
    {
        // Approved + a second up adapter (description) + Y prefix partly stolen by physical + stopped service + suspend event.
        var identity = Identity with { ExpectedDescriptions = [TunnelName] };
        var snapshot = Tunnel(Physical().Route("198.51.100.0/25", "203.0.113.1")).Route("198.51.100.0/24")
            .Interface("Backup", SnapshotBuilder.IdOf(9)).Description(TunnelName).Address("192.0.2.77/24")
            .VendorService(ServiceName, VendorServiceState.Stopped).VendorEvent(109, AfterRoutes).Build();

        var assessment = Assess(snapshot, identity);

        AssertUnknown(assessment, VpnEvidence.MultipleCandidates, VpnEvidence.RouteConflictPrefix, VpnEvidence.ServiceMismatch,
            VpnEvidence.SuspendedSuspected, VpnEvidence.SvcStopped, VpnEvidence.EvtSuspended);
        AssertConflictsPrecedeFacts(assessment);
        Assert.Equal(2, assessment.CandidateInterfaceIds.Count);
    }

    [Theory]
    [InlineData(OperStatus.Up)]
    [InlineData(OperStatus.Down)]
    public void SuspendEvent_Latest_NeverConnectedNorDisconnected(OperStatus status)
    {
        var assessment = Assess(FullTunnel().Status(status).VendorEvent(109, AfterRoutes).Build());

        AssertUnknown(assessment, VpnEvidence.SuspendedSuspected);
    }

    [Theory]
    [InlineData(99)]
    [InlineData(111)]
    [InlineData(299)]
    [InlineData(309)]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(int.MaxValue)]
    public void EventOutsideIvantiRanges_IsIgnored(int eventId)
    {
        var plain = Assess(FullTunnel().VendorEvent(eventId, AfterRoutes).Build());
        var stillSuspended = Assess(FullTunnel().VendorEvent(109, Captured.AddMinutes(-40)).VendorEvent(eventId, AfterRoutes).Build());

        Assert.Equal(VpnState.Connected, plain.State);
        Assert.Equal(Confidence.High, plain.Confidence);
        Assert.Contains(VpnEvidence.EvtNone, plain.Evidence);
        AssertUnknown(stillSuspended, VpnEvidence.SuspendedSuspected);
    }

    [Theory]
    [InlineData(101)]
    [InlineData(103)]
    [InlineData(106)]
    [InlineData(302)]
    [InlineData(304)]
    [InlineData(308)]
    public void DisconnectTypeEvent_NewerThanTunnelRoutes_EventStateMismatch(int eventId)
    {
        var assessment = Assess(FullTunnel().VendorEvent(eventId, AfterRoutes).Build());

        AssertUnknown(assessment, VpnEvidence.EventStateMismatch);
    }

    [Theory]
    [InlineData(-3600, VpnState.Connected)]
    [InlineData(-3599, VpnState.Unknown)]
    [InlineData(-3601, VpnState.Connected)]
    public void DisconnectEvent_OnTheRouteAgeBoundary(int eventOffsetSeconds, VpnState expected)
    {
        // Routes were added exactly 3600 s before capture; the event must be strictly newer to contradict them.
        var assessment = Assess(FullTunnel().VendorEvent(302, Captured.AddSeconds(eventOffsetSeconds)).Build());

        Assert.Equal(expected, assessment.State);
    }

    [Fact]
    public void DisconnectEvent_DatedInTheFuture_FailsSafeToUnknown()
    {
        var assessment = Assess(FullTunnel().VendorEvent(302, Captured.AddDays(1)).Build());

        AssertUnknown(assessment, VpnEvidence.EventStateMismatch);
    }

    [Fact]
    public void RouteAge_UInt32Max_DoesNotThrow()
    {
        var snapshot = FullTunnel().Route("203.0.113.0/24", ageSeconds: uint.MaxValue).VendorEvent(302, AfterRoutes).Build();

        var assessment = Assess(snapshot);

        Assert.NotEqual(VpnState.Connected, assessment.State);
    }

    [Fact]
    public void CapturedUtc_NearMinValue_WithOldRoutesAndDisconnectEvent_DoesNotThrow()
    {
        // A hostile or corrupt capture time must not crash the assessor: the age arithmetic would leave the DateTimeOffset range.
        var captured = DateTimeOffset.MinValue.AddHours(1);
        var snapshot = FullTunnel().CapturedAt(captured).Route("203.0.113.0/24", ageSeconds: 864000).VendorEvent(302, captured).Build();

        var exception = Record.Exception(() => Assess(snapshot));

        Assert.Null(exception);
    }

    [Theory]
    [InlineData(109, 110, VpnState.Connected)]
    [InlineData(110, 109, VpnState.Connected)]
    [InlineData(109, 300, VpnState.Connected)]
    [InlineData(300, 109, VpnState.Connected)]
    public void EventsWithEqualTimestamps_HigherIdWins_InAnyOrder(int first, int second, VpnState expected)
    {
        var assessment = Assess(FullTunnel().VendorEvent(first, AfterRoutes).VendorEvent(second, AfterRoutes).Build());

        Assert.Equal(expected, assessment.State);
        Assert.DoesNotContain(VpnEvidence.SuspendedSuspected, assessment.Evidence);
    }

    [Fact]
    public void EstablishedEventLast_ServiceStoppedAndAdapterDown_StillUnknown()
    {
        var snapshot = Tunnel(Physical()).Status(OperStatus.Down).VendorService(ServiceName, VendorServiceState.Stopped)
            .VendorEvent(301, AfterRoutes).Build();

        var assessment = Assess(snapshot);

        AssertUnknown(assessment, VpnEvidence.EventStateMismatch);
    }

    [Theory]
    [InlineData(VendorServiceState.Stopped, VpnEvidence.SvcStopped)]
    [InlineData(VendorServiceState.NotInstalled, VpnEvidence.SvcNotInstalled)]
    public void ServiceNotRunning_WithTunnelUp_NeverConnected(VendorServiceState state, VpnEvidence code)
    {
        var assessment = Assess(FullTunnel().VendorService(ServiceName, state).VendorEvent(301, AfterRoutes).Build());

        AssertUnknown(assessment, VpnEvidence.ServiceMismatch, code);
    }

    // ---------------------------------------------------------------------------------------------------------------------
    // Disconnected evidence
    // ---------------------------------------------------------------------------------------------------------------------

    [Fact]
    public void ApprovedAdapterDown_NoRoutes_DisconnectedWithFullEvidence()
    {
        var assessment = Assess(Tunnel(Physical()).Status(OperStatus.Down).Build());

        Assert.Equal(VpnState.Disconnected, assessment.State);
        Assert.NotEqual(Confidence.Low, assessment.Confidence);
        Assert.Equal(new[] { PolicyFactory.VpnAdapterId }, assessment.CandidateInterfaceIds);
        Assert.Contains(VpnEvidence.IdentApproved, assessment.Evidence);
        Assert.Contains(VpnEvidence.LinkDown, assessment.Evidence);
        Assert.Contains(VpnEvidence.NoTunnelRoutes, assessment.Evidence);
        Assert.Contains(VpnEvidence.EvtNone, assessment.Evidence);
        Assert.DoesNotContain(VpnEvidence.LinkUp, assessment.Evidence);
        Assert.DoesNotContain(assessment.Evidence, e => HeadlineCodes.Contains(e));
    }

    [Fact]
    public void PrefixOnlyIdentity_NoCandidateNoRoutes_DisconnectedMedium()
    {
        var identity = new VpnIdentity([], [], [], Identity.TunnelPrefixes);

        var assessment = Assess(Physical().Build(), identity);

        Assert.Equal(VpnState.Disconnected, assessment.State);
        Assert.Equal(Confidence.Medium, assessment.Confidence);
        Assert.Contains(VpnEvidence.IfAbsent, assessment.Evidence);
        Assert.Contains(VpnEvidence.IdentNone, assessment.Evidence);
    }

    [Fact]
    public void Disconnected_WithSuspendEvent_IsUnknown()
    {
        var assessment = Assess(Physical().VendorEvent(109, AfterRoutes).Build());

        AssertUnknown(assessment, VpnEvidence.SuspendedSuspected);
    }

    [Fact]
    public void EmptySnapshot_AndNullOptionalSections_DoNotThrowAndNeverConnect()
    {
        var empty = new SnapshotBuilder().Build() with { NrptRules = null, VendorServices = null, VendorEvents = null };

        var assessment = Assess(empty);

        Assert.NotEqual(VpnState.Connected, assessment.State);
        Assert.Contains(VpnEvidence.IfAbsent, assessment.Evidence);
        Assert.Contains(VpnEvidence.SvcUnavailable, assessment.Evidence);
        Assert.Contains(VpnEvidence.EvtNone, assessment.Evidence);
    }

    // ---------------------------------------------------------------------------------------------------------------------
    // High confidence
    // ---------------------------------------------------------------------------------------------------------------------

    [Fact]
    public void High_RequiresApprovedUpRealIpv4AndYRoutingEvidence()
    {
        var assessment = Assess(FullTunnel().Build());

        Assert.Equal(VpnState.Connected, assessment.State);
        Assert.Equal(Confidence.High, assessment.Confidence);
        Assert.Equal(
            new[] { VpnEvidence.IdentApproved, VpnEvidence.LinkUp, VpnEvidence.RouteProtectedViaVpn },
            assessment.Evidence.Where(e => e is VpnEvidence.IdentApproved or VpnEvidence.LinkUp or VpnEvidence.RouteProtectedViaVpn));
    }

    [Fact]
    public void Connected_WithoutCorroboration_IsMediumNotHigh()
    {
        var assessment = Assess(SplitTunnel().Build());

        Assert.Equal(VpnState.Connected, assessment.State);
        Assert.Equal(Confidence.Medium, assessment.Confidence);
    }

    // ---------------------------------------------------------------------------------------------------------------------
    // Stable evidence codes and shape
    // ---------------------------------------------------------------------------------------------------------------------

    [Fact]
    public void EvidenceCodes_AreStable()
    {
        string[] expected =
        [
            "IdentApproved", "IdentDesc", "IdentNone", "LinkUp", "LinkDown", "IfAbsent", "TransitionApipa",
            "RouteProtectedViaVpn", "RouteProtectedNotViaVpn", "RouteDefaultViaVpn", "RouteHalfPairViaVpn", "RouteTie", "NoTunnelRoutes",
            "DnsInTunnelPrefix", "NrptInTunnelPrefix", "SvcRunning", "SvcStopped", "SvcNotInstalled", "SvcUnavailable",
            "EvtConnected", "EvtDisconnected", "EvtSuspended", "EvtRouteChange", "EvtNone",
            "UnlistedTunnelOrStaleRoutes", "MultipleCandidates", "ServiceMismatch", "EventStateMismatch", "SuspendedSuspected",
            "RouteConflictPrefix", "SnapshotIncomplete", "PolicyNoVpnIdentity", "PartialPositive", "Fallthrough", "HintTunnelLikeAdapter",
        ];

        Assert.Equal(expected, Enum.GetNames<VpnEvidence>());
    }

    [Fact]
    public void FailSafeDefaults_UnknownIsZeroAndLowIsZero()
    {
        Assert.Equal(0, (int)VpnState.Unknown);
        Assert.Equal(0, (int)Confidence.Low);
        Assert.Equal(new[] { "Unknown", "Connected", "Disconnected" }, Enum.GetNames<VpnState>());
        Assert.Equal(new[] { "Low", "Medium", "High" }, Enum.GetNames<Confidence>());

        var unknown = VpnAssessment.Unknown(VpnEvidence.Fallthrough);

        Assert.Equal(VpnState.Unknown, unknown.State);
        Assert.Equal(Confidence.Low, unknown.Confidence);
        Assert.False(unknown.IsKnown);
        Assert.Empty(unknown.CandidateInterfaceIds);
    }

    [Fact]
    public void EvidenceCodes_IncompleteAndNoIdentityHeadlines_ArePinned()
    {
        var incomplete = Assess(Physical().Incomplete().Build());
        var noIdentity = Assess(Physical().Build(), VpnIdentity.None);
        var hinted = Assess(FullTunnel().Build(), VpnIdentity.None);

        Assert.Equal(new[] { VpnEvidence.SnapshotIncomplete }, incomplete.Evidence);
        Assert.Equal(new[] { VpnEvidence.PolicyNoVpnIdentity }, noIdentity.Evidence);
        Assert.Equal(new[] { VpnEvidence.PolicyNoVpnIdentity, VpnEvidence.HintTunnelLikeAdapter }, hinted.Evidence);
    }

    [Fact]
    public void CandidateInterfaceIds_AreSortedAndIncludeDownCandidates()
    {
        var ids = new[] { SnapshotBuilder.IdOf(7), SnapshotBuilder.IdOf(3), SnapshotBuilder.IdOf(5) };
        var identity = new VpnIdentity([ids[0], ids[1], ids[2]], [], [], Identity.TunnelPrefixes);
        var snapshot = Tunnel(Physical(), id: ids[0]).Status(OperStatus.Down)
            .Interface("B", ids[2]).Status(OperStatus.Down)
            .Interface("C", ids[1]).Status(OperStatus.Down).Build();

        var assessment = Assess(snapshot, identity);

        Assert.Equal(ids.Order().ToArray(), assessment.CandidateInterfaceIds);
        Assert.Equal(VpnState.Disconnected, assessment.State);
    }

    [Fact]
    public void TwoApprovedAdaptersUp_MultipleCandidates_Unknown()
    {
        var other = SnapshotBuilder.IdOf(9);
        var identity = Identity with { AdapterIds = [.. Identity.AdapterIds, other] };
        var snapshot = Tunnel(Physical()).Route("198.51.100.0/24").Interface("Second", other).Address("192.0.2.77/24").Build();

        var assessment = Assess(snapshot, identity);

        AssertUnknown(assessment, VpnEvidence.MultipleCandidates);
    }

    // ---------------------------------------------------------------------------------------------------------------------
    // Determinism
    // ---------------------------------------------------------------------------------------------------------------------

    [Fact]
    public void SameSnapshot_RepeatedAssessments_AreIdentical()
    {
        var assessor = new VpnAssessor(Identity);
        var snapshot = ConflictedSnapshot();

        var first = assessor.Assess(snapshot);

        for (var i = 0; i < 3; i++)
        {
            AssertSameResult(first, assessor.Assess(snapshot));
            AssertSameResult(first, new VpnAssessor(Identity).Assess(snapshot));
        }
    }

    [Fact]
    public void InterfaceAndRouteOrder_AllPermutations_DoNotChangeTheResult()
    {
        VpnIdentity twoPrefixes = Identity with { TunnelPrefixes = [.. Identity.TunnelPrefixes, Cidr.Parse(SecondPrefix)] };
        var cases = new (VpnIdentity Identity, NetworkSnapshot Snapshot)[]
        {
            (Identity, FullTunnel().VendorService(ServiceName, VendorServiceState.Running).Build()),
            (Identity, ConflictedSnapshot()),
            (twoPrefixes, Tunnel(Physical().Route(SecondPrefix, "203.0.113.1")).Dns("198.51.100.53").Route("198.51.100.0/24").Build()),
            (Identity, Tunnel(Physical()).Status(OperStatus.Down).Build()),
        };

        foreach (var (identity, snapshot) in cases)
        {
            var expected = Assess(snapshot, identity);

            foreach (var interfaces in Permutations(snapshot.Interfaces))
            {
                foreach (var routes in new[] { snapshot.Routes, [.. snapshot.Routes.Reverse()] })
                {
                    AssertSameResult(expected, Assess(snapshot with { Interfaces = interfaces, Routes = routes }, identity));
                }
            }
        }
    }

    [Fact]
    public void IdentityListOrder_DoesNotChangeTheResult()
    {
        var other = SnapshotBuilder.IdOf(9);
        var prefixes = new[] { Cidr.Parse(SecondPrefix), PolicyFactory.ProtectedY };
        var forward = new VpnIdentity([PolicyFactory.VpnAdapterId, other], [TunnelName, "Backup"], [ServiceName], prefixes);
        var backward = new VpnIdentity([other, PolicyFactory.VpnAdapterId], ["Backup", TunnelName], [ServiceName], [.. prefixes.Reverse()]);
        var snapshot = Tunnel(Physical().Route(SecondPrefix, "203.0.113.1")).Dns("198.51.100.53").Route("198.51.100.0/24")
            .Interface("Second", other).Description("Backup").Status(OperStatus.Down).Build();

        AssertSameResult(Assess(snapshot, forward), Assess(snapshot, backward));
    }

    [Fact]
    public void ServicesEventsAndNrptOrder_DoNotChangeTheResult()
    {
        var snapshot = FullTunnel().Nrpt([".corp.example.invalid"], ["198.51.100.53"])
            .VendorService("Other", VendorServiceState.Stopped).VendorService(ServiceName, VendorServiceState.Running)
            .VendorEvent(105, AfterRoutes).VendorEvent(301, AfterRoutes).VendorEvent(109, Captured.AddMinutes(-45)).Build();
        var reordered = snapshot with
        {
            VendorServices = [.. snapshot.VendorServices!.Reverse()],
            VendorEvents = [.. snapshot.VendorEvents!.Reverse()],
        };

        var expected = Assess(snapshot);

        AssertSameResult(expected, Assess(reordered));
        Assert.Equal(VpnState.Connected, expected.State);
    }

    // ---------------------------------------------------------------------------------------------------------------------
    // Exhaustive sweep of signal combinations: invariants that hold for every snapshot
    // ---------------------------------------------------------------------------------------------------------------------

    [Fact]
    public void SignalSweep_InvariantsHoldForEveryCombination()
    {
        var connected = 0;
        var high = 0;
        var disconnected = 0;
        var unknown = 0;

        foreach (var c in SweepCases())
        {
            var assessment = Assess(c.Snapshot);
            var label = c.ToString();
            var evidence = assessment.Evidence;

            Assert.True(assessment.State != VpnState.Unknown || assessment.Confidence == Confidence.Low, $"Unknown must be Low: {label}");
            Assert.True(assessment.State != VpnState.Connected || assessment.Confidence != Confidence.Low, $"Connected never Low: {label}");
            Assert.True(assessment.State != VpnState.Disconnected || assessment.Confidence != Confidence.Low, $"Disconnected never Low: {label}");
            Assert.Equal(assessment.State != VpnState.Unknown, assessment.IsKnown);
            Assert.NotEmpty(evidence);
            Assert.Equal(evidence.Count, evidence.Distinct().Count());
            AssertConflictsPrecedeFacts(assessment, label);
            Assert.True(
                assessment.State != VpnState.Unknown || evidence.Any(HeadlineCodes.Contains),
                $"Unknown must carry a conflict or headline code: {label}");

            // Determinism: a reversed table gives the same answer.
            var reversed = c.Snapshot with
            {
                Interfaces = [.. c.Snapshot.Interfaces.Reverse()],
                Routes = [.. c.Snapshot.Routes.Reverse()],
                VendorServices = c.Snapshot.VendorServices?.Reverse().ToArray(),
                VendorEvents = c.Snapshot.VendorEvents?.Reverse().ToArray(),
            };
            AssertSameResult(assessment, Assess(reversed), label);

            switch (assessment.State)
            {
                case VpnState.Connected:
                    connected++;
                    Assert.True(c.TunnelUp && c.RealAddress, $"Connected needs an up adapter with a real IPv4: {label}");
                    Assert.True(c.Routes is SweepRoutes.Y or SweepRoutes.Default or SweepRoutes.YAndDefault, $"Connected needs Y routing: {label}");
                    Assert.True(c.Service is not (VendorServiceState.Stopped or VendorServiceState.NotInstalled), $"Connected with service down: {label}");
                    Assert.True(c.Event is not (109 or 302), $"Connected with suspend/disconnect event: {label}");
                    Assert.Contains(VpnEvidence.LinkUp, evidence);
                    Assert.Contains(VpnEvidence.RouteProtectedViaVpn, evidence);
                    Assert.False(evidence.Any(ConflictCodes.Contains), $"Connected carries a conflict code: {label}");
                    Assert.Equal(new[] { PolicyFactory.VpnAdapterId }, assessment.CandidateInterfaceIds);
                    if (assessment.Confidence == Confidence.High)
                    {
                        high++;
                        Assert.Contains(VpnEvidence.IdentApproved, evidence);
                    }

                    break;
                case VpnState.Disconnected:
                    disconnected++;
                    Assert.False(c.TunnelUp && c.RealAddress, $"Disconnected with an up adapter: {label}");
                    Assert.DoesNotContain(VpnEvidence.LinkUp, evidence);
                    Assert.DoesNotContain(VpnEvidence.RouteProtectedViaVpn, evidence);
                    Assert.DoesNotContain(VpnEvidence.RouteDefaultViaVpn, evidence);
                    Assert.True(c.Event is not (300 or 109), $"Disconnected with connect/suspend event: {label}");
                    Assert.False(evidence.Any(ConflictCodes.Contains), $"Disconnected carries a conflict code: {label}");
                    break;
                default:
                    unknown++;
                    break;
            }
        }

        // The sweep must exercise all three outcomes, otherwise the invariants above prove nothing.
        Assert.True(connected > 0 && high > 0 && disconnected > 0 && unknown > 0, $"sweep coverage: {connected}/{high}/{disconnected}/{unknown}");
    }

    private enum SweepRoutes { None, Y, Default, YAndDefault, YViaPhysical }

    private enum SweepAddress { Real, Apipa, Ipv6Only, Loopback }

    private sealed record SweepCase(
        NetworkSnapshot Snapshot, bool TunnelPresent, bool TunnelUp, SweepAddress Address, SweepRoutes Routes,
        VendorServiceState? Service, int? Event)
    {
        public bool RealAddress => Address == SweepAddress.Real;

        public override string ToString() =>
            $"present={TunnelPresent} up={TunnelUp} address={Address} routes={Routes} service={Service?.ToString() ?? "null"} event={Event?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "none"}";
    }

    private static IEnumerable<SweepCase> SweepCases()
    {
        string[] addresses = ["198.51.100.5/24", "169.254.7.9/16", "2001:db8::5/64", "127.0.0.1/8"];
        VendorServiceState?[] services = [null, VendorServiceState.Running, VendorServiceState.Stopped, VendorServiceState.NotInstalled];
        int?[] events = [null, 300, 302, 109];
        (bool Present, OperStatus Status)[] states = [(false, OperStatus.Up), (true, OperStatus.Up), (true, OperStatus.Down), (true, OperStatus.Dormant)];

        foreach (var (present, status) in states)
        {
            foreach (var address in Enum.GetValues<SweepAddress>())
            {
                foreach (var routes in Enum.GetValues<SweepRoutes>())
                {
                    foreach (var service in services)
                    {
                        foreach (var evt in events)
                        {
                            var builder = Physical();
                            if (present)
                            {
                                builder = Tunnel(builder, addresses[(int)address]).Status(status);
                            }

                            // An absent adapter leaves its routes orphaned (LUID without an interface).
                            builder = AddSweepRoutes(builder, routes);
                            if (service is { } state)
                            {
                                builder.VendorService(ServiceName, state);
                            }

                            if (evt is { } id)
                            {
                                builder.VendorEvent(id, AfterRoutes);
                            }

                            yield return new SweepCase(
                                builder.Build(), present, present && status == OperStatus.Up, address, routes, service, evt);
                        }
                    }
                }
            }
        }
    }

    private static SnapshotBuilder AddSweepRoutes(SnapshotBuilder builder, SweepRoutes routes)
    {
        var withY = routes is SweepRoutes.Y or SweepRoutes.YAndDefault or SweepRoutes.YViaPhysical;
        var withDefault = routes is SweepRoutes.Default or SweepRoutes.YAndDefault;
        if (withY)
        {
            builder.Route("198.51.100.0/24", luid: TunnelLuid);
        }

        if (withDefault)
        {
            builder.Route("0.0.0.0/0", "198.51.100.1", luid: TunnelLuid);
        }

        if (routes == SweepRoutes.YViaPhysical)
        {
            builder.Route("198.51.100.0/25", "203.0.113.1", luid: PhysicalLuid);
        }

        return builder;
    }

    // ---------------------------------------------------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------------------------------------------------

    private static void AssertUnknown(VpnAssessment assessment, params VpnEvidence[] expectedEvidence)
    {
        Assert.Equal(VpnState.Unknown, assessment.State);
        Assert.Equal(Confidence.Low, assessment.Confidence);
        Assert.False(assessment.IsKnown);
        foreach (var evidence in expectedEvidence)
        {
            Assert.Contains(evidence, assessment.Evidence);
        }
    }

    private static void AssertSameResult(VpnAssessment expected, VpnAssessment actual, string? label = null)
    {
        Assert.True(expected.State == actual.State, $"state differs: {label}");
        Assert.True(expected.Confidence == actual.Confidence, $"confidence differs: {label}");
        Assert.True(expected.Evidence.SequenceEqual(actual.Evidence), $"evidence differs: {label}");
        Assert.True(expected.CandidateInterfaceIds.SequenceEqual(actual.CandidateInterfaceIds), $"candidates differ: {label}");
    }

    // Every conflict/headline code comes before the first fact code.
    private static void AssertConflictsPrecedeFacts(VpnAssessment assessment, string? label = null)
    {
        var firstFact = assessment.Evidence.ToList().FindIndex(e => !HeadlineCodes.Contains(e));
        var lastHeadline = assessment.Evidence.ToList().FindLastIndex(HeadlineCodes.Contains);
        Assert.True(firstFact < 0 || lastHeadline < firstFact, $"conflict codes must precede facts: {label}");
    }

    private static IEnumerable<IReadOnlyList<T>> Permutations<T>(IReadOnlyList<T> items)
    {
        if (items.Count <= 1)
        {
            yield return items;
            yield break;
        }

        for (var i = 0; i < items.Count; i++)
        {
            var rest = items.Where((_, index) => index != i).ToList();
            foreach (var tail in Permutations(rest))
            {
                yield return [items[i], .. tail];
            }
        }
    }

    // Approved adapter up (full tunnel) + stolen Y prefix + a stopped service: several conflicts in a larger snapshot.
    private static NetworkSnapshot ConflictedSnapshot() =>
        Tunnel(Physical().Route("198.51.100.0/25", "203.0.113.1")).Dns("198.51.100.53")
            .Route("0.0.0.0/0", "198.51.100.1").Route("198.51.100.0/24")
            .Interface("Other VPN", UnlistedTunnelId).IfType(131).Address("192.0.2.9/24").Ipv4(metric: 5)
            .VendorService(ServiceName, VendorServiceState.Stopped).VendorEvent(109, AfterRoutes).Build();

    // First interface: the X network card, owner of the default route (effective metric 50).
    private static SnapshotBuilder Physical() => new SnapshotBuilder()
        .Interface("Ethernet").Address("203.0.113.10/24").Gateway("203.0.113.1").Ipv4(metric: 50)
        .Route("0.0.0.0/0", "203.0.113.1");

    // The X network card without any route: nothing reaches the Y prefix unless the tunnel carries it.
    private static SnapshotBuilder PhysicalNoDefault() => new SnapshotBuilder()
        .Interface("Ethernet").Address("203.0.113.10/24").Gateway("203.0.113.1").Ipv4(metric: 50);

    // Appends the VPN adapter (effective metric 1) as the current interface: Route/Dns calls that follow apply to it.
    private static SnapshotBuilder Tunnel(SnapshotBuilder builder, string address = "198.51.100.5/24", Guid? id = null) =>
        builder.Interface(TunnelName, id ?? PolicyFactory.VpnAdapterId).IfType(131).Address(address).Ipv4(metric: 1);

    private static SnapshotBuilder FullTunnel() => FullTunnelAt("198.51.100.5/24");

    private static SnapshotBuilder FullTunnelAt(string address) => Tunnel(Physical(), address).Dns("198.51.100.53")
        .Route("0.0.0.0/0", "198.51.100.1").Route("198.51.100.0/24");

    private static SnapshotBuilder SplitTunnel() => Tunnel(Physical()).Route("198.51.100.0/24");
}
