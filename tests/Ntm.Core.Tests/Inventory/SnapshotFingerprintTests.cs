using System.Text.RegularExpressions;
using Ntm.Core.Inventory;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Inventory;

public partial class SnapshotFingerprintTests
{
    private static SnapshotBuilder Builder(uint metric = 10, uint age = 3600) => new SnapshotBuilder()
        .Interface("Ethernet").Address("203.0.113.10/24").Gateway("203.0.113.1").Dns("203.0.113.2")
            .Route("0.0.0.0/0", "203.0.113.1", metric, age)
            .Route("203.0.113.0/24", metric: 281, ageSeconds: age)
        .Interface("Tunnel").IfType(131).Address("198.51.100.5/24")
            .Route("198.51.100.0/24", metric: 5, ageSeconds: age);

    [GeneratedRegex("^[0-9a-f]{64}$")]
    private static partial Regex LowerCaseSha256Hex();

    [Fact]
    public void Compute_Snapshot_ReturnsLowerCaseSha256Hex()
    {
        var hash = SnapshotFingerprint.Compute(Builder().Build());

        Assert.Matches(LowerCaseSha256Hex(), hash);
    }

    [Fact]
    public void Compute_SameContentDifferentOrder_SameHash()
    {
        var snapshot = Builder().Build();
        var reordered = snapshot with
        {
            Interfaces = [.. snapshot.Interfaces.Reverse()],
            Routes = [.. snapshot.Routes.Reverse()],
        };

        Assert.Equal(SnapshotFingerprint.Compute(snapshot), SnapshotFingerprint.Compute(reordered));
    }

    [Fact]
    public void Compute_AgeOnlyChange_SameHash()
    {
        var young = Builder(age: 5).Build();
        var old = Builder(age: 86400).Build();

        Assert.Equal(SnapshotFingerprint.Compute(young), SnapshotFingerprint.Compute(old));
    }

    [Fact]
    public void Compute_CapturedTimeOnlyChange_SameHash()
    {
        var first = Builder().CapturedAt(new DateTimeOffset(2026, 1, 15, 8, 0, 0, TimeSpan.Zero)).Build();
        var later = Builder().CapturedAt(new DateTimeOffset(2026, 1, 16, 9, 30, 0, TimeSpan.Zero)).Build();

        Assert.Equal(SnapshotFingerprint.Compute(first), SnapshotFingerprint.Compute(later));
    }

    [Fact]
    public void Compute_RouteMetricChange_DifferentHash()
    {
        var before = Builder(metric: 10).Build();
        var after = Builder(metric: 11).Build();

        Assert.NotEqual(SnapshotFingerprint.Compute(before), SnapshotFingerprint.Compute(after));
    }

    [Fact]
    public void Compute_InterfaceChange_DifferentHash()
    {
        var before = Builder().Build();
        var after = Builder().Status(OperStatus.Down).Build();

        Assert.NotEqual(SnapshotFingerprint.Compute(before), SnapshotFingerprint.Compute(after));
    }

    [Fact]
    public void Compute_Snapshot_DoesNotModifyInput()
    {
        var snapshot = Builder().Build();
        var capturedUtc = snapshot.CapturedUtc;
        var firstRoute = snapshot.Routes[0];

        _ = SnapshotFingerprint.Compute(snapshot);

        Assert.Equal(capturedUtc, snapshot.CapturedUtc);
        Assert.Equal(firstRoute, snapshot.Routes[0]);
    }
}
