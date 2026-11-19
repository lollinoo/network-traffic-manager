using System.Runtime.InteropServices;

namespace Ntm.Windows.Interop;

// The ONLY route-write imports in the repository. Used solely by NativeRouteTableWriter (G0 service mode); NETIO_STATUS is
// returned directly, so no SetLastError is needed.
internal static partial class IpHlpApiWrite
{
    [LibraryImport("iphlpapi.dll")]
    internal static partial int CreateIpForwardEntry2(in MIB_IPFORWARD_ROW2 row);

    [LibraryImport("iphlpapi.dll")]
    internal static partial int DeleteIpForwardEntry2(in MIB_IPFORWARD_ROW2 row);
}
