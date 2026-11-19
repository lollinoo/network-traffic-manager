using Ntm.Core.Inventory;
using Ntm.Core.Vpn;

namespace Ntm.Service.Snapshots;

// FR-03: the service's snapshot memory. Current plus the last snapshot taken with the VPN stably Disconnected and stably
// Connected; VpnDiff() compares the two. Written by the orchestrator, read by IPC handlers on any thread: readers see one
// immutable state object, so Current and the slots are never torn.
internal sealed class SnapshotStore
{
    private static readonly IReadOnlySet<Guid> NoVpnInterfaces = new HashSet<Guid>();

    private readonly object _writeGate = new();
    private State _state = new(null, null, null, NoVpnInterfaces);

    public NetworkSnapshot? Current => Volatile.Read(ref _state).Current;

    public NetworkSnapshot? LastVpnDisconnected => Volatile.Read(ref _state).Disconnected;

    public NetworkSnapshot? LastVpnConnected => Volatile.Read(ref _state).Connected;

    // stable is the tracker's stable state; Unknown only refreshes Current. vpnInterfaceIds (from the connected assessment) are
    // kept with the connected snapshot so the diff can tag the VPN's own interface changes as expected.
    public void Update(NetworkSnapshot snapshot, VpnState stable, IReadOnlySet<Guid>? vpnInterfaceIds = null)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (!Enum.IsDefined(stable))
        {
            throw new ArgumentOutOfRangeException(nameof(stable), stable, "Undefined VPN state.");
        }

        lock (_writeGate)
        {
            var old = _state;
            _state = stable switch
            {
                VpnState.Disconnected => old with { Current = snapshot, Disconnected = snapshot },
                VpnState.Connected => old with { Current = snapshot, Connected = snapshot, VpnIds = vpnInterfaceIds ?? NoVpnInterfaces },
                _ => old with { Current = snapshot },
            };
        }
    }

    // Null until both a Disconnected and a Connected snapshot exist.
    public SnapshotDiff? VpnDiff()
    {
        var state = Volatile.Read(ref _state);
        return state.Disconnected is { } before && state.Connected is { } after
            ? SnapshotDiffer.Compare(before, after, state.VpnIds)
            : null;
    }

    private sealed record State(NetworkSnapshot? Current, NetworkSnapshot? Disconnected, NetworkSnapshot? Connected, IReadOnlySet<Guid> VpnIds);
}
