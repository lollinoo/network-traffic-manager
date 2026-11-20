using System.Net;
using Ntm.Core.Inventory;
using Ntm.Core.Vpn;

namespace Ntm.Core.Ports;

// Implemented by Ntm.Windows.
public interface INetworkInventory
{
    Task<NetworkSnapshot> CaptureAsync(CaptureOptions options, CancellationToken ct);
}

// Implemented by Ntm.Windows (used by the CLI).
public interface IBestRouteQuery
{
    BestRouteResult Query(IPAddress destination);
}

// Implemented by Ntm.Windows.
public interface INetworkChangeSource
{
    IAsyncEnumerable<NetworkChangeSignal> WatchAsync(CancellationToken ct);
}

// Implemented by Core VpnAssessor.
public interface IVpnDetector
{
    VpnAssessment Assess(NetworkSnapshot snapshot);
}
