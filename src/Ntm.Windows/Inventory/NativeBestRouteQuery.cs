using System.Net;
using Ntm.Core.Inventory;
using Ntm.Core.Ports;
using Ntm.Windows.Interop;

namespace Ntm.Windows.Inventory;

// The OS's own answer (GetBestRoute2) for a destination. A pure lookup: no packets are sent, nothing is changed. A failed lookup is
// Found=false with the native status in NativeCode; it never throws for a native error.
public sealed unsafe class NativeBestRouteQuery : IBestRouteQuery
{
    public BestRouteResult Query(IPAddress destination)
    {
        ArgumentNullException.ThrowIfNull(destination);
        if (!InteropGuard.IsSupportedProcess)
        {
            return Failed(Win32Error.NotSupported);
        }

        var target = SockAddr.FromIPAddress(destination);
        MIB_IPFORWARD_ROW2 best = default;
        SOCKADDR_INET bestSource = default;
        var status = (int)IpHlpApi.GetBestRoute2(null, 0, null, &target, 0, &best, &bestSource);
        if (status != Win32Error.Success)
        {
            return Failed(status);
        }

        return new BestRouteResult(true, best.InterfaceLuid, SockAddr.ToIPAddress(best.NextHop), SockAddr.ToIPAddress(bestSource), Win32Error.Success);
    }

    private static BestRouteResult Failed(int nativeCode) => new(false, 0, null, null, nativeCode);
}
