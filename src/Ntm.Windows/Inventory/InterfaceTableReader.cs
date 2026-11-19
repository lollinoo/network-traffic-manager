using Ntm.Core.Inventory;
using Ntm.Windows.Interop;

namespace Ntm.Windows.Inventory;

// Rows are keyed by interface LUID. Status is 0 or the Win32 error of the call; a family that is not installed is "no rows", not a failure.
internal sealed record InterfaceTableResult(IReadOnlyDictionary<ulong, IpFamilyState> Rows, int Status);

// GetIpInterfaceTable for one address family: Connected, DisableDefaultRoutes and Metric per interface. Read-only; never throws.
internal static unsafe class InterfaceTableReader
{
    public static InterfaceTableResult Read(ushort family)
    {
        var rows = new Dictionary<ulong, IpFamilyState>();
        if (!InteropGuard.IsSupportedProcess)
        {
            return new InterfaceTableResult(rows, Win32Error.NotSupported);
        }

        var status = (int)IpHlpApi.GetIpInterfaceTable(family, out var table);
        if (status == Win32Error.NotSupported)
        {
            return new InterfaceTableResult(rows, Win32Error.Success);
        }

        if (status != Win32Error.Success)
        {
            return new InterfaceTableResult(rows, status);
        }

        try
        {
            var first = IpHlpApi.Rows(table);
            for (uint i = 0; i < table->NumEntries; i++)
            {
                var row = first + i;
                rows[row->InterfaceLuid] = new IpFamilyState(row->Connected != 0, row->Metric, row->DisableDefaultRoutes != 0);
            }
        }
        finally
        {
            IpHlpApi.FreeMibTable(table);
        }

        return new InterfaceTableResult(rows, Win32Error.Success);
    }
}
