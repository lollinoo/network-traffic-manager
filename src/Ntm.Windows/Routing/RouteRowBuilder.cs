using System.Net;
using System.Net.Sockets;
using Ntm.Core.Execution;
using Ntm.Core.Net;
using Ntm.Core.Routing;
using Ntm.Windows.Interop;

namespace Ntm.Windows.Routing;

// Pure: builds the exact MIB_IPFORWARD_ROW2 for a write request and refuses (no row, no P/Invoke) anything outside the
// approved-route envelope. Last defence layer (D15) behind the planner and the executor: LUID != 0, the Core route invariants
// for the destination (IPv4 only, prefix >= 8, no reserved range) and an on-link (0.0.0.0) or usable unicast IPv4 next hop.
internal static class RouteRowBuilder
{
    private const int NetMgmtProtocol = 3; // MIB_IPPROTO_NETMGMT
    private const uint Infinite = uint.MaxValue;

    internal static bool TryBuild(RouteWriteRequest request, out MIB_IPFORWARD_ROW2 row)
    {
        ArgumentNullException.ThrowIfNull(request);
        row = default;

        if (request.InterfaceLuid == 0
            || request.NextHop is not { AddressFamily: AddressFamily.InterNetwork } nextHop
            || RouteSafety.CheckDestination(request.Destination, []) is not null
            || (!nextHop.Equals(IPAddress.Any) && !IpRules.IsUsableUnicastIpv4(nextHop)))
        {
            return false;
        }

        // Every field is explicit; nothing relies on InitializeIpForwardEntry defaults.
        row = new MIB_IPFORWARD_ROW2
        {
            InterfaceLuid = request.InterfaceLuid,
            InterfaceIndex = 0,
            DestinationPrefix = new IP_ADDRESS_PREFIX
            {
                Prefix = SockAddr.FromIPv4(request.Destination.Network),
                PrefixLength = (byte)request.Destination.PrefixLength,
            },
            NextHop = SockAddr.FromIPv4(request.NextHop),
            SitePrefixLength = 0,
            ValidLifetime = Infinite,
            PreferredLifetime = Infinite,
            Metric = request.Metric,
            Protocol = NetMgmtProtocol,
            Loopback = 0,
            AutoconfigureAddress = 0,
            Publish = 0,
            Immortal = 0,
            Age = 0,
            Origin = 0,
        };
        return true;
    }
}
