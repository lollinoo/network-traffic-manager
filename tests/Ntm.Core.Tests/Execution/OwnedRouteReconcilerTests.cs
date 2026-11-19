using System.Net;
using Ntm.Core.Execution;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Routing;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Execution;

public sealed class OwnedRouteReconcilerTests
{
    private const string Destination = "10.50.0.0/16";
    private const string NextHop = "203.0.113.1";
    private const uint OwnedMetric = 5;

    private static readonly DateTimeOffset Captured = SnapshotBuilder.DefaultCapturedUtc;
    private static readonly DateTimeOffset Applied = Captured.AddMinutes(-10);
    private static readonly DateTimeOffset Boot = Captured.AddDays(-1);

    private static OwnedRoute Owned(DateTimeOffset? appliedUtc = null, ulong? luid = null) => new(
        Guid.NewGuid(), Guid.NewGuid(), "ex-1",
        new RouteKey(SnapshotBuilder.IdOf(1), Cidr.Parse(Destination), IPAddress.Parse(NextHop)),
        luid ?? SnapshotBuilder.LuidOf(1), OwnedMetric, appliedUtc ?? Applied, "policy-1", 1, true);

    private static SnapshotBuilder Ethernet() =>
        new SnapshotBuilder().Interface("Ethernet").Address("203.0.113.10/24").Gateway(NextHop);

    private static OwnedRouteStatus ClassifyOne(OwnedRoute route, NetworkSnapshot live, DateTimeOffset? boot = null) =>
        Assert.Single(OwnedRouteReconciler.Classify([route], live, boot ?? Boot)).Status;

    [Fact]
    public void Classify_RoutePresentWithSameMetricAndOldEnoughAge_Present()
    {
        var live = Ethernet().Route(Destination, NextHop, OwnedMetric, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.Present, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_InterfaceGone_RemovedWithInterface()
    {
        var live = new SnapshotBuilder().Interface("Other", SnapshotBuilder.IdOf(9), SnapshotBuilder.LuidOf(9))
            .Address("198.51.100.5/24").Build();

        Assert.Equal(OwnedRouteStatus.RemovedWithInterface, ClassifyOne(Owned(), live));
    }

    [Theory]
    [InlineData(OperStatus.Down)]
    [InlineData(OperStatus.NotPresent)]
    [InlineData(OperStatus.LowerLayerDown)]
    public void Classify_InterfaceNotUp_RemovedWithInterface(OperStatus status)
    {
        var live = Ethernet().Status(status).Route(Destination, NextHop, OwnedMetric, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.RemovedWithInterface, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_InterfaceNoLongerCoversNextHop_RemovedWithInterface()
    {
        var live = new SnapshotBuilder().Interface("Ethernet").Address("198.51.100.5/24")
            .Route(Destination, NextHop, OwnedMetric, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.RemovedWithInterface, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_InterfaceHasOnlyIpv6Address_RemovedWithInterface()
    {
        var live = new SnapshotBuilder().Interface("Ethernet").Address("2001:db8::5/64")
            .Route(Destination, NextHop, OwnedMetric, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.RemovedWithInterface, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_LuidChangedButInterfaceIdSame_ResolvesByInterfaceId()
    {
        var newLuid = SnapshotBuilder.LuidOf(7);
        var live = new SnapshotBuilder().Interface("Ethernet", SnapshotBuilder.IdOf(1), newLuid)
            .Address("203.0.113.10/24").Route(Destination, NextHop, OwnedMetric, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.Present, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_InterfaceIdGoneButItsLuidReusedByAnotherAdapter_RemovedWithInterface()
    {
        // The GUID is the identity: an adapter that now holds the apply-time LUID is not our interface.
        var live = new SnapshotBuilder().Interface("Other", SnapshotBuilder.IdOf(9), SnapshotBuilder.LuidOf(1))
            .Address("203.0.113.10/24").Route(Destination, NextHop, OwnedMetric, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.RemovedWithInterface, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_AbsentKeyWithInterfaceUp_RemovedExternal()
    {
        var live = Ethernet().Route("10.60.0.0/16", NextHop, OwnedMetric, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.RemovedExternal, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_SameDestinationOtherNextHop_RemovedExternal()
    {
        var live = Ethernet().Route(Destination, "203.0.113.2", OwnedMetric, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.RemovedExternal, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_SameKeyOnOtherInterface_RemovedExternal()
    {
        var live = Ethernet().Interface("Second").Address("203.0.113.20/24")
            .Route(Destination, NextHop, OwnedMetric, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.RemovedExternal, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_AgeYoungerThanApply_ReplacedOrModified()
    {
        var live = Ethernet().Route(Destination, NextHop, OwnedMetric, ageSeconds: 30).Build();

        Assert.Equal(OwnedRouteStatus.ReplacedOrModified, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_AgeWithinTolerance_Present()
    {
        // Applied 600 s before the capture; an age of 596 s is within the 5 s tolerance, 594 s is not.
        var live = Ethernet().Route(Destination, NextHop, OwnedMetric, ageSeconds: 596).Build();

        Assert.Equal(OwnedRouteStatus.Present, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_AgeJustBeyondTolerance_ReplacedOrModified()
    {
        var live = Ethernet().Route(Destination, NextHop, OwnedMetric, ageSeconds: 594).Build();

        Assert.Equal(OwnedRouteStatus.ReplacedOrModified, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_AgeOlderThanApply_Present()
    {
        var live = Ethernet().Route(Destination, NextHop, OwnedMetric, ageSeconds: 7200).Build();

        Assert.Equal(OwnedRouteStatus.Present, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_MetricChanged_ReplacedOrModified()
    {
        var live = Ethernet().Route(Destination, NextHop, OwnedMetric + 10, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.ReplacedOrModified, ClassifyOne(Owned(), live));
    }

    [Fact]
    public void Classify_AppliedBeforeBootAndRouteAbsent_GoneAfterReboot()
    {
        var live = Ethernet().Route("10.60.0.0/16", NextHop, OwnedMetric, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.GoneAfterReboot, ClassifyOne(Owned(appliedUtc: Boot.AddMinutes(-1)), live));
    }

    [Fact]
    public void Classify_AppliedBeforeBootButRouteLiveAndOldEnough_Present()
    {
        // The wall clock stepped back after the service started: BootUtc (wall clock minus uptime) is now later than the apply. A
        // route still in the table is never released by the boot heuristic, or the kill switch would leave an orphan.
        var live = Ethernet().Route(Destination, NextHop, OwnedMetric, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.Present, ClassifyOne(Owned(appliedUtc: Captured.AddMinutes(-10)), live, Captured.AddMinutes(-5)));
    }

    [Fact]
    public void Classify_AppliedBeforeBootButRouteLiveAndYoungerThanTheApply_ReplacedOrModified()
    {
        // After a real reboot an identical live route was recreated by someone else: ambiguous (Degraded), never released.
        var live = Ethernet().Route(Destination, NextHop, OwnedMetric, ageSeconds: 600).Build();

        Assert.Equal(OwnedRouteStatus.ReplacedOrModified, ClassifyOne(Owned(appliedUtc: Boot.AddMinutes(-1)), live));
    }

    [Fact]
    public void Classify_AppliedBeforeBootAndInterfaceGone_GoneAfterReboot()
    {
        var live = new SnapshotBuilder().Build();

        Assert.Equal(OwnedRouteStatus.GoneAfterReboot, ClassifyOne(Owned(appliedUtc: Boot.AddMinutes(-1)), live));
    }

    [Fact]
    public void Classify_AppliedExactlyAtBoot_NotGoneAfterReboot()
    {
        var live = Ethernet().Route(Destination, NextHop, OwnedMetric, ageSeconds: 86400).Build();

        Assert.Equal(OwnedRouteStatus.Present, ClassifyOne(Owned(appliedUtc: Boot), live));
    }

    [Fact]
    public void Classify_SeveralRoutes_OneFindingPerRouteInInputOrder()
    {
        var live = Ethernet().Route(Destination, NextHop, OwnedMetric, ageSeconds: 600).Build();
        var present = Owned();
        var gone = Owned(appliedUtc: Boot.AddMinutes(-1)) with
        {
            Key = new RouteKey(SnapshotBuilder.IdOf(1), Cidr.Parse("10.80.0.0/16"), IPAddress.Parse(NextHop)),
        };
        var removed = present with
        {
            OperationId = Guid.NewGuid(),
            Key = present.Key with { Destination = Cidr.Parse("10.70.0.0/16") },
        };

        var findings = OwnedRouteReconciler.Classify([gone, removed, present], live, Boot);

        Assert.Equal([gone, removed, present], findings.Select(f => f.Route));
        Assert.Equal(
            [OwnedRouteStatus.GoneAfterReboot, OwnedRouteStatus.RemovedExternal, OwnedRouteStatus.Present],
            findings.Select(f => f.Status));
    }

    [Fact]
    public void Classify_NoOwnedRoutes_Empty()
    {
        Assert.Empty(OwnedRouteReconciler.Classify([], Ethernet().Build(), Boot));
    }
}
