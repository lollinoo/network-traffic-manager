using System.Net;
using Ntm.Windows.Interop;

namespace Ntm.Windows.Inventory;

// Raw copy of one MIB_IPFORWARD_ROW2. A null address means the family was not IPv4/IPv6; NextHop is null for an on-link route.
internal sealed record RouteRecord(
    ulong InterfaceLuid, IPAddress? Destination, int PrefixLength, IPAddress? NextHop, uint Metric, uint Protocol, uint Origin,
    uint Age, bool Loopback, bool Immortal, bool Publish);

// Status is 0 or the Win32 error of the call; "not found" (an empty table) is success.
internal sealed record RouteReadResult(IReadOnlyList<RouteRecord> Routes, int Status);

// GetIpForwardTable2(AF_UNSPEC): IPv4 and IPv6 forwarding table. Read-only; never throws.
internal static unsafe class RouteTableReader
{
    public static RouteReadResult Read()
    {
        var routes = new List<RouteRecord>();
        if (!InteropGuard.IsSupportedProcess)
        {
            return new RouteReadResult(routes, Win32Error.NotSupported);
        }

        var status = (int)IpHlpApi.GetIpForwardTable2(SockAddr.AfUnspec, out var table);
        if (status == Win32Error.NotFound)
        {
            return new RouteReadResult(routes, Win32Error.Success);
        }

        if (status != Win32Error.Success)
        {
            return new RouteReadResult(routes, status);
        }

        try
        {
            var first = IpHlpApi.Rows(table);
            for (uint i = 0; i < table->NumEntries; i++)
            {
                var row = first + i;
                routes.Add(new RouteRecord(
                    row->InterfaceLuid,
                    SockAddr.ToIPAddress(in row->DestinationPrefix.Prefix),
                    row->DestinationPrefix.PrefixLength,
                    SockAddr.IsZero(in row->NextHop) ? null : SockAddr.ToIPAddress(in row->NextHop),
                    row->Metric, (uint)row->Protocol, (uint)row->Origin, row->Age,
                    row->Loopback != 0, row->Immortal != 0, row->Publish != 0));
            }
        }
        finally
        {
            IpHlpApi.FreeMibTable(table);
        }

        return new RouteReadResult(routes, Win32Error.Success);
    }
}
