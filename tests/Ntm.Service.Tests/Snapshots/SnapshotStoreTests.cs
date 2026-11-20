using Ntm.Core.Inventory;
using Ntm.Core.Vpn;
using Ntm.Service.Snapshots;

namespace Ntm.Service.Tests.Snapshots;

public class SnapshotStoreTests
{
    private static readonly Guid PhysicalId = Guid.Parse("11111111-1111-1111-1111-111111111111");
    private static readonly Guid VpnId = Guid.Parse("22222222-2222-2222-2222-222222222222");

    private static NetworkInterfaceInfo Nic(Guid id, ulong luid, string name, uint ifType = 6, uint tunnelType = 0) =>
        new(id, luid, (uint)luid, name, name, ifType, tunnelType, OperStatus.Up,
            new IpFamilyState(true, 25, false), null, [], [], [], string.Empty, null);

    private static NetworkSnapshot Snapshot(DateTimeOffset capturedUtc, params NetworkInterfaceInfo[] interfaces) =>
        new(NetworkSnapshot.CurrentSchemaVersion, capturedUtc, ExecutionContextKind.Service, true, [], interfaces, [], [], null, null, null);

    private static NetworkSnapshot Disconnected() => Snapshot(new DateTimeOffset(2026, 1, 1, 8, 0, 0, TimeSpan.Zero), Nic(PhysicalId, 1, "Ethernet"));

    private static NetworkSnapshot Connected() =>
        Snapshot(new DateTimeOffset(2026, 1, 1, 9, 0, 0, TimeSpan.Zero), Nic(PhysicalId, 1, "Ethernet"), Nic(VpnId, 2, "Pulse Secure", 131, 1));

    [Fact]
    public void NewStore_HasNoSnapshotsAndNoDiff()
    {
        var store = new SnapshotStore();

        Assert.Null(store.Current);
        Assert.Null(store.LastVpnDisconnected);
        Assert.Null(store.LastVpnConnected);
        Assert.Null(store.VpnDiff());
    }

    [Fact]
    public void Update_Disconnected_SetsCurrentAndDisconnectedSlotOnly()
    {
        var store = new SnapshotStore();
        var snapshot = Disconnected();

        store.Update(snapshot, VpnState.Disconnected);

        Assert.Same(snapshot, store.Current);
        Assert.Same(snapshot, store.LastVpnDisconnected);
        Assert.Null(store.LastVpnConnected);
    }

    [Fact]
    public void Update_Connected_SetsCurrentAndConnectedSlotOnly()
    {
        var store = new SnapshotStore();
        var snapshot = Connected();

        store.Update(snapshot, VpnState.Connected);

        Assert.Same(snapshot, store.Current);
        Assert.Same(snapshot, store.LastVpnConnected);
        Assert.Null(store.LastVpnDisconnected);
    }

    [Fact]
    public void Update_Unknown_OnlyUpdatesCurrent()
    {
        var store = new SnapshotStore();
        var disconnected = Disconnected();
        var connected = Connected();
        store.Update(disconnected, VpnState.Disconnected);
        store.Update(connected, VpnState.Connected);
        var unknown = Snapshot(new DateTimeOffset(2026, 1, 1, 10, 0, 0, TimeSpan.Zero));

        store.Update(unknown, VpnState.Unknown);

        Assert.Same(unknown, store.Current);
        Assert.Same(disconnected, store.LastVpnDisconnected);
        Assert.Same(connected, store.LastVpnConnected);
    }

    [Fact]
    public void Update_UnknownFirst_LeavesSlotsEmpty()
    {
        var store = new SnapshotStore();
        var unknown = Disconnected();

        store.Update(unknown, VpnState.Unknown);

        Assert.Same(unknown, store.Current);
        Assert.Null(store.LastVpnDisconnected);
        Assert.Null(store.LastVpnConnected);
    }

    [Fact]
    public void Update_SameStateTwice_KeepsLatestInSlot()
    {
        var store = new SnapshotStore();
        var first = Disconnected();
        var second = Snapshot(first.CapturedUtc.AddMinutes(5), Nic(PhysicalId, 1, "Ethernet"));

        store.Update(first, VpnState.Disconnected);
        store.Update(second, VpnState.Disconnected);

        Assert.Same(second, store.LastVpnDisconnected);
        Assert.Same(second, store.Current);
    }

    [Fact]
    public void Update_NullSnapshot_Throws()
    {
        var store = new SnapshotStore();

        Assert.Throws<ArgumentNullException>(() => store.Update(null!, VpnState.Connected));
    }

    [Fact]
    public void Update_UndefinedState_ThrowsAndLeavesStoreUntouched()
    {
        var store = new SnapshotStore();

        Assert.Throws<ArgumentOutOfRangeException>(() => store.Update(Disconnected(), (VpnState)99));
        Assert.Null(store.Current);
    }

    [Fact]
    public void VpnDiff_OnlyDisconnected_IsNull()
    {
        var store = new SnapshotStore();
        store.Update(Disconnected(), VpnState.Disconnected);

        Assert.Null(store.VpnDiff());
    }

    [Fact]
    public void VpnDiff_OnlyConnected_IsNull()
    {
        var store = new SnapshotStore();
        store.Update(Connected(), VpnState.Connected);

        Assert.Null(store.VpnDiff());
    }

    [Fact]
    public void VpnDiff_BothSides_ReportsAddedVpnInterface()
    {
        var store = new SnapshotStore();
        store.Update(Disconnected(), VpnState.Disconnected);
        store.Update(Connected(), VpnState.Connected);

        var diff = store.VpnDiff();

        Assert.NotNull(diff);
        var entry = Assert.Single(diff.Changes, c => c.Area == DiffArea.Interface);
        Assert.Equal(ChangeKind.Added, entry.Kind);
        Assert.Contains(VpnId.ToString(), entry.Key, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void VpnDiff_WithVpnInterfaceIds_TagsAddedInterfaceAsExpectedVpnChange()
    {
        var store = new SnapshotStore();
        store.Update(Disconnected(), VpnState.Disconnected);
        store.Update(Connected(), VpnState.Connected, new HashSet<Guid> { VpnId });

        var diff = store.VpnDiff();

        Assert.NotNull(diff);
        Assert.Equal(DiffTag.ExpectedVpnChange, Assert.Single(diff.Changes, c => c.Area == DiffArea.Interface).Tag);
    }

    [Fact]
    public void VpnDiff_WithoutVpnInterfaceIds_DoesNotTagAddedInterfaceAsExpectedVpnChange()
    {
        var store = new SnapshotStore();
        store.Update(Disconnected(), VpnState.Disconnected);
        store.Update(Connected(), VpnState.Connected);

        var diff = store.VpnDiff();

        Assert.NotNull(diff);
        Assert.NotEqual(DiffTag.ExpectedVpnChange, Assert.Single(diff.Changes, c => c.Area == DiffArea.Interface).Tag);
    }

    [Fact]
    public void VpnDiff_IdsFromConnectedUpdate_SurviveLaterUnknownUpdate()
    {
        var store = new SnapshotStore();
        store.Update(Disconnected(), VpnState.Disconnected);
        store.Update(Connected(), VpnState.Connected, new HashSet<Guid> { VpnId });
        store.Update(Snapshot(DateTimeOffset.UnixEpoch), VpnState.Unknown);

        var diff = store.VpnDiff();

        Assert.NotNull(diff);
        Assert.Equal(DiffTag.ExpectedVpnChange, Assert.Single(diff.Changes, c => c.Area == DiffArea.Interface).Tag);
    }

    [Fact]
    public void VpnDiff_NewerConnectedWithoutIds_DropsPreviousIds()
    {
        var store = new SnapshotStore();
        store.Update(Disconnected(), VpnState.Disconnected);
        store.Update(Connected(), VpnState.Connected, new HashSet<Guid> { VpnId });
        store.Update(Connected(), VpnState.Connected);

        var diff = store.VpnDiff();

        Assert.NotNull(diff);
        Assert.NotEqual(DiffTag.ExpectedVpnChange, Assert.Single(diff.Changes, c => c.Area == DiffArea.Interface).Tag);
    }

    [Fact]
    public void VpnDiff_IdenticalSnapshots_HasNoChanges()
    {
        var store = new SnapshotStore();
        var snapshot = Disconnected();
        store.Update(snapshot, VpnState.Disconnected);
        store.Update(snapshot, VpnState.Connected);

        var diff = store.VpnDiff();

        Assert.NotNull(diff);
        Assert.Empty(diff.Changes);
    }

    [Fact]
    public async Task Reads_DuringConcurrentUpdates_NeverSeeTornState()
    {
        var store = new SnapshotStore();
        var disconnected = Disconnected();
        var connected = Connected();
        using var done = new CancellationTokenSource();

        var writer = Task.Run(() =>
        {
            for (var i = 0; i < 2000; i++)
            {
                store.Update(disconnected, VpnState.Disconnected);
                store.Update(connected, VpnState.Connected);
            }

            done.Cancel();
        }, TestContext.Current.CancellationToken);

        var reader = Task.Run(() =>
        {
            while (!done.IsCancellationRequested)
            {
                var current = store.Current;
                Assert.True(current is null || ReferenceEquals(current, disconnected) || ReferenceEquals(current, connected));
                var diff = store.VpnDiff();
                Assert.True(diff is null || diff.Changes.Count > 0);
            }
        }, TestContext.Current.CancellationToken);

        await Task.WhenAll(writer, reader);
    }
}
