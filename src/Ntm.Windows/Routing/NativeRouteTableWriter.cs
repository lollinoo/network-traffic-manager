using Ntm.Core.Execution;
using Ntm.Core.Ports;
using Ntm.Windows.Interop;

namespace Ntm.Windows.Routing;

// The only native route-write path of the product. The service registers it only when every G0 condition holds; it is
// never constructed or called in tests. A refused request returns InvalidParameter without touching the OS.
public sealed class NativeRouteTableWriter : IRouteTableWriter
{
    public RouteWriteResult Create(RouteWriteRequest request) => Write(request, IpHlpApiWrite.CreateIpForwardEntry2);

    public RouteWriteResult Delete(RouteWriteRequest request) => Write(request, IpHlpApiWrite.DeleteIpForwardEntry2);

    private delegate int NativeWrite(in MIB_IPFORWARD_ROW2 row);

    private static RouteWriteResult Write(RouteWriteRequest request, NativeWrite native)
    {
        if (!RouteRowBuilder.TryBuild(request, out var row))
        {
            return new RouteWriteResult(RouteWriteStatus.InvalidParameter, Win32Error.InvalidParameter);
        }

        var code = native(in row);
        return new RouteWriteResult(Map(code), code);
    }

    private static RouteWriteStatus Map(int code) => code switch
    {
        Win32Error.Success => RouteWriteStatus.Ok,
        Win32Error.ObjectAlreadyExists => RouteWriteStatus.AlreadyExists,
        Win32Error.NotFound or Win32Error.FileNotFound => RouteWriteStatus.NotFound,
        Win32Error.AccessDenied => RouteWriteStatus.AccessDenied,
        _ => RouteWriteStatus.Failed,
    };
}
