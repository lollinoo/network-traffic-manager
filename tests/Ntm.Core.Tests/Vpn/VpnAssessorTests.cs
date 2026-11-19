using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.Tests.TestKit;
using Ntm.Core.Vpn;

namespace Ntm.Core.Tests.Vpn;

// FR-02 (SPEC 7.2). Documentation ranges: physical X network 203.0.113.0/24, protected Y prefix 198.51.100.0/24 (PolicyFactory).
// Fixtures capture at 08:00 UTC; every route is 60 minutes old (added 07:00).
public class VpnAssessorTests
{
    private const string ServiceName = "PulseSecureService";
    private const string TunnelName = "Ivanti Secure Access";

    private static readonly DateTimeOffset Captured = SnapshotBuilder.DefaultCapturedUtc;
    private static readonly DateTimeOffset BeforeRoutes = Captured.AddMinutes(-90);
    private static readonly DateTimeOffset AfterRoutes = Captured.AddMinutes(-30);
    private static readonly ulong PhysicalLuid = SnapshotBuilder.LuidOf(1);
    private static readonly Guid UnlistedTunnelId = new("a1b2c3d4-0000-4000-8000-0000000000ff");

    // Approved adapter id + tunnel prefix 198.51.100.0/24 (the owner Y protected prefix of PolicyFactory.Active()).
    private static readonly VpnIdentity Identity = VpnIdentity.From(PolicyFactory.Active());
    private static readonly VpnIdentity DescriptionIdentity = new([], ["ivanti secure access"], [], Identity.TunnelPrefixes);

    private static readonly Dictionary<string, Scenario> Scenarios = new()
    {
        ["full-tunnel"] = new(Identity, FullTunnel().Build()),
        ["full-tunnel-no-prefixes"] = FullTunnelNoPrefixes(),
        ["split-tunnel"] = new(Identity, SplitTunnel().Build()),
        ["split-tunnel-service-running"] = new(Identity, SplitTunnel().VendorService(ServiceName, VendorServiceState.Running).Build()),
        ["description-corroborated"] = DescriptionCandidate(corroborated: true),
        ["description-uncorroborated"] = DescriptionCandidate(corroborated: false),
        ["adapter-absent"] = new(Identity, Physical().Build()),
        ["adapter-down"] = new(Identity, Tunnel(Physical()).Status(OperStatus.Down).Build()),
        ["unlisted-tunnel"] = UnlistedTunnel(),
        ["apipa"] = new(Identity, Tunnel(Physical(), "169.254.7.9/16").Route("198.51.100.0/24").Build()),
        ["suspended"] = Suspended(resumed: false),
        ["two-candidates"] = TwoUpCandidates(),
        ["y-prefix-tie"] = TieOnYPrefix(),
        ["y-prefix-via-physical"] = YPrefixViaPhysical(),
        ["service-stopped"] = new(Identity, FullTunnel().VendorService(ServiceName, VendorServiceState.Stopped).Build()),
        ["event-mismatch"] = new(Identity, FullTunnel().VendorEvent(302, AfterRoutes).Build()),
        ["incomplete"] = new(Identity, FullTunnel().Incomplete("ROUTES").Build()),
        ["no-identity"] = new(VpnIdentity.None, FullTunnel().Build()),
    };

    public static TheoryData<string> ScenarioNames => new(Scenarios.Keys);

    [Fact]
    public void From_ActivePolicy_UsesAdapterIdsAndOnlyOwnerYPrefixes()
    {
        var identity = VpnIdentity.From(PolicyFactory.Active());

        Assert.Equal(new[] { PolicyFactory.VpnAdapterId }, identity.AdapterIds);
        Assert.Equal(new[] { PolicyFactory.ProtectedY }, identity.TunnelPrefixes);
        Assert.Empty(identity.ExpectedDescriptions);
        Assert.True(identity.IsConfigured);
    }

    [Fact]
    public void From_NoServiceNames_DefaultsToPulseSecureService()
    {
        Assert.Equal(new[] { ServiceName }, VpnIdentity.From(PolicyFactory.Active()).ExpectedServiceNames);
    }

    [Fact]
    public void From_DescriptionsAndServiceNames_AreKept()
    {
        var policy = PolicyFactory.Active() with { Vpn = new VpnPolicy("Ivanti", true, true, [], [TunnelName], ["First", "Second"]) };

        var identity = VpnIdentity.From(policy);

        Assert.Empty(identity.AdapterIds);
        Assert.Equal(new[] { TunnelName }, identity.ExpectedDescriptions);
        Assert.Equal(new[] { "First", "Second" }, identity.ExpectedServiceNames);
    }

    [Fact]
    public void From_InertPolicy_IsNotConfigured()
    {
        Assert.False(VpnIdentity.From(PolicyFactory.Inert()).IsConfigured);
    }

    [Fact]
    public void NoIdentityPolicy_UnknownLow()
    {
        var snapshot = FullTunnel().Build();

        var assessment = new VpnAssessor(VpnIdentity.From(PolicyFactory.Inert())).Assess(snapshot);

        AssertUnknown(assessment, VpnEvidence.PolicyNoVpnIdentity, VpnEvidence.HintTunnelLikeAdapter);
    }

    [Fact]
    public void NoIdentityPolicy_NoTunnelLikeAdapter_NoHint()
    {
        var assessment = new VpnAssessor(VpnIdentity.None).Assess(Physical().Build());

        AssertUnknown(assessment, VpnEvidence.PolicyNoVpnIdentity);
        Assert.DoesNotContain(VpnEvidence.HintTunnelLikeAdapter, assessment.Evidence);
    }

    [Fact]
    public void IncompleteSnapshot_Unknown()
    {
        var assessment = Scenarios["incomplete"].Assess();

        AssertUnknown(assessment, VpnEvidence.SnapshotIncomplete);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SingleDefaultRouteOnly_NeverConnected(bool onUnlistedTunnel)
    {
        // A default route is held by the physical NIC, or by a tunnel adapter that the policy does not list.
        var snapshot = onUnlistedTunnel
            ? Tunnel(Physical(), id: UnlistedTunnelId).Route("0.0.0.0/0", "198.51.100.1").Build()
            : Physical().Build();

        var assessment = new VpnAssessor(Identity).Assess(snapshot);

        Assert.NotEqual(VpnState.Connected, assessment.State);
    }

    [Fact]
    public void ServiceRunningAlone_NeverConnected()
    {
        var snapshot = Physical().VendorService(ServiceName, VendorServiceState.Running).Build();

        var assessment = new VpnAssessor(Identity).Assess(snapshot);

        Assert.NotEqual(VpnState.Connected, assessment.State);
        Assert.Contains(VpnEvidence.SvcRunning, assessment.Evidence);
    }

    [Fact]
    public void ServiceStoppedAlone_NeverDisconnected()
    {
        // The tunnel looks fully connected; a stopped service is a contradiction, not proof of Disconnected.
        var assessment = Scenarios["service-stopped"].Assess();

        AssertUnknown(assessment, VpnEvidence.ServiceMismatch, VpnEvidence.SvcStopped);
    }

    [Fact]
    public void ServiceStoppedAndAdapterAbsent_DisconnectedMediumAtMost()
    {
        var snapshot = Physical().VendorService(ServiceName, VendorServiceState.Stopped).Build();

        var assessment = new VpnAssessor(Identity).Assess(snapshot);

        Assert.Equal(VpnState.Disconnected, assessment.State);
        Assert.Equal(Confidence.Medium, assessment.Confidence);
    }

    [Fact]
    public void FullTunnel_ApprovedAdapter_AllYPrefixesVia_DnsCorroborated_ConnectedHigh()
    {
        // T02
        var assessment = Scenarios["full-tunnel"].Assess();

        Assert.Equal(VpnState.Connected, assessment.State);
        Assert.Equal(Confidence.High, assessment.Confidence);
        Assert.Equal(new[] { PolicyFactory.VpnAdapterId }, assessment.CandidateInterfaceIds);
        Assert.Contains(VpnEvidence.IdentApproved, assessment.Evidence);
        Assert.Contains(VpnEvidence.LinkUp, assessment.Evidence);
        Assert.Contains(VpnEvidence.RouteProtectedViaVpn, assessment.Evidence);
        Assert.Contains(VpnEvidence.RouteDefaultViaVpn, assessment.Evidence);
        Assert.Contains(VpnEvidence.DnsInTunnelPrefix, assessment.Evidence);
    }

    [Fact]
    public void FullTunnel_HalfPairOnTunnel_RecordsHalfPairEvidence()
    {
        var snapshot = Tunnel(Physical()).Dns("198.51.100.53")
            .Route("0.0.0.0/1", "198.51.100.1").Route("128.0.0.0/1", "198.51.100.1").Build();

        var assessment = new VpnAssessor(Identity).Assess(snapshot);

        Assert.Equal(VpnState.Connected, assessment.State);
        Assert.Equal(Confidence.Medium, assessment.Confidence);
        Assert.Contains(VpnEvidence.RouteHalfPairViaVpn, assessment.Evidence);
        Assert.DoesNotContain(VpnEvidence.RouteDefaultViaVpn, assessment.Evidence);
    }

    [Fact]
    public void FullTunnel_NrptServerInTunnelPrefix_CorroboratesHigh()
    {
        var snapshot = Tunnel(Physical()).Route("0.0.0.0/0", "198.51.100.1").Route("198.51.100.0/24")
            .Nrpt([".corp.example.invalid"], ["198.51.100.53"]).Build();

        var assessment = new VpnAssessor(Identity).Assess(snapshot);

        Assert.Equal(VpnState.Connected, assessment.State);
        Assert.Equal(Confidence.High, assessment.Confidence);
        Assert.Contains(VpnEvidence.NrptInTunnelPrefix, assessment.Evidence);
    }

    [Theory]
    [InlineData("none", Confidence.Medium)]
    [InlineData("service", Confidence.High)]
    [InlineData("event", Confidence.High)]
    public void SplitTunnel_DefaultOnPhysical_YPrefixesViaTunnel_ConnectedMediumOrHigh(string corroborator, Confidence expected)
    {
        var builder = corroborator switch
        {
            "service" => SplitTunnel().VendorService(ServiceName, VendorServiceState.Running),
            "event" => SplitTunnel().VendorEvent(301, AfterRoutes),
            _ => SplitTunnel(),
        };

        var assessment = new VpnAssessor(Identity).Assess(builder.Build());

        Assert.Equal(VpnState.Connected, assessment.State);
        Assert.Equal(expected, assessment.Confidence);
    }

    [Fact]
    public void FullTunnelNoTunnelPrefixes_AtMostMedium()
    {
        var scenario = FullTunnelNoPrefixes();
        var corroborated = scenario.Snapshot with
        {
            VendorServices = [new VendorServiceStatus(ServiceName, VendorServiceState.Running)],
            VendorEvents = [new VendorEvent(301, AfterRoutes)],
        };

        var assessment = new VpnAssessor(scenario.Identity).Assess(corroborated);

        Assert.Equal(VpnState.Connected, assessment.State);
        Assert.Equal(Confidence.Medium, assessment.Confidence);
    }

    [Fact]
    public void DescriptionCandidate_Corroborated_ConnectedMedium()
    {
        var assessment = DescriptionCandidate(corroborated: true).Assess();

        Assert.Equal(VpnState.Connected, assessment.State);
        Assert.Equal(Confidence.Medium, assessment.Confidence);
        Assert.Contains(VpnEvidence.IdentDesc, assessment.Evidence);
        Assert.DoesNotContain(VpnEvidence.IdentApproved, assessment.Evidence);
    }

    [Fact]
    public void DescriptionCandidate_Uncorroborated_PartialPositiveUnknown()
    {
        var assessment = DescriptionCandidate(corroborated: false).Assess();

        AssertUnknown(assessment, VpnEvidence.PartialPositive);
    }

    [Fact]
    public void AdapterAbsent_NoTunnelRoutes_Disconnected()
    {
        // T01
        var assessment = Scenarios["adapter-absent"].Assess();

        Assert.Equal(VpnState.Disconnected, assessment.State);
        Assert.Equal(Confidence.Medium, assessment.Confidence);
        Assert.Empty(assessment.CandidateInterfaceIds);
        Assert.Contains(VpnEvidence.IfAbsent, assessment.Evidence);
        Assert.Contains(VpnEvidence.NoTunnelRoutes, assessment.Evidence);
    }

    [Theory]
    [InlineData(null, Confidence.High)]
    [InlineData(302, Confidence.High)]
    [InlineData(303, Confidence.Medium)]
    public void ApprovedAdapterDown_Disconnected_ConfidenceFollowsLastEvent(int? eventId, Confidence expected)
    {
        var builder = Tunnel(Physical()).Status(OperStatus.Down);
        if (eventId is { } id)
        {
            builder.VendorEvent(id, AfterRoutes);
        }

        var assessment = new VpnAssessor(Identity).Assess(builder.Build());

        Assert.Equal(VpnState.Disconnected, assessment.State);
        Assert.Equal(expected, assessment.Confidence);
        Assert.Contains(VpnEvidence.LinkDown, assessment.Evidence);
    }

    [Fact]
    public void StaleTunnelRoutesWithoutAdapter_Unknown()
    {
        var assessment = UnlistedTunnel().Assess();

        AssertUnknown(assessment, VpnEvidence.UnlistedTunnelOrStaleRoutes);
    }

    [Fact]
    public void StaleRoutesOnApprovedAdapterWithoutAddress_Unknown()
    {
        // OperStatus Up with an IPv4 family but no address: not "up", yet the Y prefix is still routed through it.
        var snapshot = Tunnel(Physical()).Edit(i => i with { Addresses = [] }).Route("198.51.100.0/24").Build();

        var assessment = new VpnAssessor(Identity).Assess(snapshot);

        AssertUnknown(assessment, VpnEvidence.UnlistedTunnelOrStaleRoutes);
    }

    [Fact]
    public void StaleHalfRouteOnApprovedAdapterWithoutAddress_Unknown()
    {
        // 128.0.0.0/1 is the best route to the Y prefix and sits on the approved adapter: it is no F1 hit (a /1 proves nothing about
        // the prefix) but it still carries the Y traffic, so "Disconnected" would be wrong.
        var snapshot = Tunnel(Physical()).Edit(i => i with { Addresses = [] }).Route("128.0.0.0/1", "198.51.100.1").Build();

        var assessment = new VpnAssessor(Identity).Assess(snapshot);

        AssertUnknown(assessment, VpnEvidence.UnlistedTunnelOrStaleRoutes);
        Assert.NotEqual(VpnState.Disconnected, assessment.State);
    }

    [Fact]
    public void ApipaOnly_TransitionUnknown()
    {
        var assessment = Scenarios["apipa"].Assess();

        AssertUnknown(assessment, VpnEvidence.TransitionApipa);
    }

    [Fact]
    public void Suspended109_Unknown()
    {
        var assessment = Suspended(resumed: false).Assess();

        AssertUnknown(assessment, VpnEvidence.SuspendedSuspected, VpnEvidence.EvtSuspended);
    }

    [Fact]
    public void Suspended109_FollowedBy110_NotSuspected()
    {
        var assessment = Suspended(resumed: true).Assess();

        Assert.Equal(VpnState.Connected, assessment.State);
        Assert.DoesNotContain(VpnEvidence.SuspendedSuspected, assessment.Evidence);
    }

    [Fact]
    public void TwoUpCandidates_Unknown()
    {
        var assessment = TwoUpCandidates().Assess();

        AssertUnknown(assessment, VpnEvidence.MultipleCandidates);
        Assert.Equal(2, assessment.CandidateInterfaceIds.Count);
    }

    [Fact]
    public void TieOnYPrefix_Unknown()
    {
        var assessment = TieOnYPrefix().Assess();

        AssertUnknown(assessment, VpnEvidence.RouteTie);
    }

    [Fact]
    public void TieBetweenTwoPhysicalDefaultRoutes_NoVpnAdapter_Disconnected()
    {
        // T01: a dock and the onboard NIC share the default route at the same effective metric; no candidate is involved.
        var snapshot = Physical().Interface("Dock").Address("203.0.113.20/24").Gateway("203.0.113.1").Ipv4(metric: 50)
            .Route("0.0.0.0/0", "203.0.113.1").Build();

        var assessment = new VpnAssessor(Identity).Assess(snapshot);

        Assert.Equal(VpnState.Disconnected, assessment.State);
        Assert.Equal(Confidence.Medium, assessment.Confidence);
        Assert.DoesNotContain(VpnEvidence.RouteTie, assessment.Evidence);
        Assert.Contains(VpnEvidence.RouteProtectedNotViaVpn, assessment.Evidence);
    }

    [Fact]
    public void TieBetweenPhysicalAndUnlistedTunnelOnYPrefix_Unknown()
    {
        // The tunnel that is not in the policy shares the best route to the Y prefix: it is still "other tunnel" evidence.
        var snapshot = Tunnel(Physical(), id: UnlistedTunnelId).Route("198.51.100.0/24", metric: 49)
            .Route("198.51.100.0/24", "203.0.113.1", luid: PhysicalLuid).Build();

        var assessment = new VpnAssessor(Identity).Assess(snapshot);

        AssertUnknown(assessment, VpnEvidence.UnlistedTunnelOrStaleRoutes);
    }

    [Fact]
    public void TieBetweenTwoRoutesOfTheApprovedAdapter_IsAHitNotATie()
    {
        // Two equal-cost next hops on the tunnel: every tied route is on the candidate.
        var snapshot = Tunnel(Physical()).Route("198.51.100.0/24", "198.51.100.1").Route("198.51.100.0/24", "198.51.100.2").Build();

        var assessment = new VpnAssessor(Identity).Assess(snapshot);

        Assert.Equal(VpnState.Connected, assessment.State);
        Assert.Contains(VpnEvidence.RouteProtectedViaVpn, assessment.Evidence);
        Assert.DoesNotContain(VpnEvidence.RouteTie, assessment.Evidence);
    }

    [Theory]
    [InlineData(true, VpnState.Connected, Confidence.Medium)]
    [InlineData(false, VpnState.Unknown, Confidence.Low)]
    public void DefaultRouteOnApprovedAdapter_IsNotAProtectedPrefixHit_FullTunnelNeedsDns(bool dns, VpnState state, Confidence confidence)
    {
        // Y only resolves through the default route the adapter owns: F1 proves nothing, F2 needs F3 (DNS in the tunnel prefix).
        var builder = Tunnel(Physical()).Route("0.0.0.0/0", "198.51.100.1").VendorService(ServiceName, VendorServiceState.Running);
        var snapshot = (dns ? builder.Dns("198.51.100.53") : builder).Build();

        var assessment = new VpnAssessor(Identity).Assess(snapshot);

        Assert.Equal(state, assessment.State);
        Assert.Equal(confidence, assessment.Confidence);
        Assert.DoesNotContain(VpnEvidence.RouteProtectedViaVpn, assessment.Evidence);
        Assert.Contains(VpnEvidence.RouteDefaultViaVpn, assessment.Evidence);
    }

    [Fact]
    public void RouteOlderThanTheRepresentableTime_DisconnectEventNewer_UnknownWithoutThrowing()
    {
        // The route add time (CapturedUtc - AgeSeconds) leaves the DateTimeOffset range: the route is older than any event.
        var captured = DateTimeOffset.MinValue.AddHours(1);
        var snapshot = FullTunnel().CapturedAt(captured).VendorEvent(302, captured).Build();
        snapshot = snapshot with { Routes = [.. snapshot.Routes.Select(r => r with { AgeSeconds = uint.MaxValue })] };

        var assessment = new VpnAssessor(Identity).Assess(snapshot);

        AssertUnknown(assessment, VpnEvidence.EventStateMismatch);
    }

    [Fact]
    public void YPrefixRoutedViaPhysicalWhileTunnelUp_Unknown()
    {
        var assessment = YPrefixViaPhysical().Assess();

        AssertUnknown(assessment, VpnEvidence.RouteConflictPrefix, VpnEvidence.RouteProtectedNotViaVpn);
    }

    [Fact]
    public void ConnectedLookingTunnel_DisconnectEventAfterRoutes_EventStateMismatch()
    {
        var assessment = Scenarios["event-mismatch"].Assess();

        AssertUnknown(assessment, VpnEvidence.EventStateMismatch);
    }

    [Fact]
    public void ConnectedLookingTunnel_DisconnectEventBeforeRoutes_Connected()
    {
        var assessment = new VpnAssessor(Identity).Assess(FullTunnel().VendorEvent(302, BeforeRoutes).Build());

        Assert.Equal(VpnState.Connected, assessment.State);
        Assert.DoesNotContain(VpnEvidence.EventStateMismatch, assessment.Evidence);
    }

    [Fact]
    public void AdapterAbsent_EstablishedEventLast_EventStateMismatch()
    {
        var snapshot = Physical().VendorEvent(300, AfterRoutes).Build();

        var assessment = new VpnAssessor(Identity).Assess(snapshot);

        AssertUnknown(assessment, VpnEvidence.EventStateMismatch);
    }

    [Theory]
    [MemberData(nameof(ScenarioNames))]
    public void ShuffledInput_SameResult(string name)
    {
        var scenario = Scenarios[name];
        var expected = scenario.Assess();

        foreach (var variant in Reorderings(scenario.Snapshot))
        {
            var actual = new VpnAssessor(scenario.Identity).Assess(variant);

            Assert.Equal(expected.State, actual.State);
            Assert.Equal(expected.Confidence, actual.Confidence);
            Assert.Equal(expected.Evidence, actual.Evidence);
            Assert.Equal(expected.CandidateInterfaceIds, actual.CandidateInterfaceIds);
        }
    }

    [Theory]
    [MemberData(nameof(ScenarioNames))]
    public void ConnectedConfidence_NeverLow(string name)
    {
        var assessment = Scenarios[name].Assess();

        Assert.True(assessment.State != VpnState.Connected || assessment.Confidence != Confidence.Low);
        Assert.True(assessment.State != VpnState.Unknown || assessment.Confidence == Confidence.Low);
        Assert.Equal(assessment.State != VpnState.Unknown, assessment.IsKnown);
    }

    private static void AssertUnknown(VpnAssessment assessment, params VpnEvidence[] expectedEvidence)
    {
        Assert.Equal(VpnState.Unknown, assessment.State);
        Assert.Equal(Confidence.Low, assessment.Confidence);
        foreach (var evidence in expectedEvidence)
        {
            Assert.Contains(evidence, assessment.Evidence);
        }
    }

    // First interface: the X network card, owner of the default route (effective metric 50).
    private static SnapshotBuilder Physical() => new SnapshotBuilder()
        .Interface("Ethernet").Address("203.0.113.10/24").Gateway("203.0.113.1").Ipv4(metric: 50)
        .Route("0.0.0.0/0", "203.0.113.1");

    // Appends the VPN adapter as the current interface (effective metric 1): Route/Dns calls that follow apply to it.
    private static SnapshotBuilder Tunnel(SnapshotBuilder builder, string address = "198.51.100.5/24", Guid? id = null) =>
        builder.Interface(TunnelName, id ?? PolicyFactory.VpnAdapterId).IfType(131).Address(address).Ipv4(metric: 1);

    private static SnapshotBuilder FullTunnel() => Tunnel(Physical()).Dns("198.51.100.53")
        .Route("0.0.0.0/0", "198.51.100.1").Route("198.51.100.0/24");

    private static SnapshotBuilder SplitTunnel() => Tunnel(Physical()).Route("198.51.100.0/24");

    private static Scenario FullTunnelNoPrefixes() => new(Identity with { TunnelPrefixes = [] }, FullTunnel().Build());

    // Identified by description only (no approved id), case-insensitive; the tunnel id is not in the policy.
    private static Scenario DescriptionCandidate(bool corroborated)
    {
        var builder = Tunnel(Physical(), id: SnapshotBuilder.IdOf(9)).Description("Ivanti Secure Access").Route("198.51.100.0/24");
        return new(DescriptionIdentity, (corroborated ? builder.VendorService(ServiceName, VendorServiceState.Running) : builder).Build());
    }

    private static Scenario UnlistedTunnel() =>
        new(Identity, Tunnel(Physical(), id: UnlistedTunnelId).Route("198.51.100.0/24").Build());

    private static Scenario Suspended(bool resumed)
    {
        var builder = SplitTunnel().VendorEvent(109, Captured.AddMinutes(-40));
        return new(Identity, (resumed ? builder.VendorEvent(110, AfterRoutes) : builder).Build());
    }

    // The approved adapter plus a second adapter that matches the expected description, both up.
    private static Scenario TwoUpCandidates()
    {
        var builder = SplitTunnel().Interface("Backup", SnapshotBuilder.IdOf(9)).Description(TunnelName).Address("192.0.2.77/24");
        return new(Identity with { ExpectedDescriptions = [TunnelName] }, builder.Build());
    }

    // Physical (0 + 50) and tunnel (49 + 1) reach the Y prefix at the same prefix length and effective metric.
    private static Scenario TieOnYPrefix() => new(Identity,
        Tunnel(Physical()).Route("198.51.100.0/24", metric: 49)
            .Route("198.51.100.0/24", "203.0.113.1", luid: PhysicalLuid).Build());

    // A more specific physical route steals the start of the Y prefix while the tunnel is up.
    private static Scenario YPrefixViaPhysical() => new(Identity,
        Tunnel(Physical()).Route("198.51.100.0/24").Route("198.51.100.0/25", "203.0.113.1", luid: PhysicalLuid).Build());

    private static IEnumerable<NetworkSnapshot> Reorderings(NetworkSnapshot snapshot)
    {
        foreach (var (rotate, reverse) in new[] { (0, true), (1, false), (2, true) })
        {
            yield return snapshot with
            {
                Interfaces = Reorder(snapshot.Interfaces, rotate, reverse)!,
                Routes = Reorder(snapshot.Routes, rotate, reverse)!,
                NrptRules = Reorder(snapshot.NrptRules, rotate, reverse),
                VendorServices = Reorder(snapshot.VendorServices, rotate, reverse),
                VendorEvents = Reorder(snapshot.VendorEvents, rotate, reverse),
            };
        }
    }

    private static List<T>? Reorder<T>(IReadOnlyList<T>? items, int rotate, bool reverse)
    {
        if (items is null)
        {
            return null;
        }

        var list = items.ToList();
        if (reverse)
        {
            list.Reverse();
        }

        var shift = list.Count == 0 ? 0 : rotate % list.Count;
        return [.. list.Skip(shift), .. list.Take(shift)];
    }

    private sealed record Scenario(VpnIdentity Identity, NetworkSnapshot Snapshot)
    {
        public VpnAssessment Assess() => new VpnAssessor(Identity).Assess(Snapshot);
    }
}
