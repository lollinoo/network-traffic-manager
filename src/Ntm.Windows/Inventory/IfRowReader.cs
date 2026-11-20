using System.Runtime.InteropServices;
using Ntm.Windows.Interop;

namespace Ntm.Windows.Inventory;

// Raw copy of the MIB_IF_ROW2 members the inventory uses. Everything is managed: the table is freed before this leaves the reader.
internal sealed record IfRowRecord(ulong Luid, uint IfIndex, Guid Id, string Alias, uint IfType, bool FilterInterface);

// Status is 0 or the Win32 error of the call.
internal sealed record IfRowReadResult(IReadOnlyList<IfRowRecord> Rows, int Status);

// GetIfTable2: the interface table with the per-interface flags that GetAdaptersAddresses does not expose. Read-only; never throws.
internal static unsafe class IfRowReader
{
    public static IfRowReadResult Read()
    {
        if (!InteropGuard.IsSupportedProcess)
        {
            return new IfRowReadResult([], Win32Error.NotSupported);
        }

        var status = (int)IpHlpApi.GetIfTable2(out var table);
        if (status != Win32Error.Success)
        {
            return new IfRowReadResult([], status);
        }

        try
        {
            var rows = new List<IfRowRecord>((int)Math.Min(table->NumEntries, 4096));
            var first = IpHlpApi.Rows(table);
            for (uint i = 0; i < table->NumEntries; i++)
            {
                var row = first + i;
                rows.Add(new IfRowRecord(
                    row->InterfaceLuid, row->InterfaceIndex, row->InterfaceGuid, Text(row->Alias), row->Type,
                    (row->InterfaceAndOperStatusFlags & IpHlpApi.IfFlagFilterInterface) != 0));
            }

            return new IfRowReadResult(rows, Win32Error.Success);
        }
        finally
        {
            IpHlpApi.FreeMibTable(table);
        }
    }

    // NUL-terminated WCHAR[257]; a buffer without a terminator is read in full.
    private static string Text(ReadOnlySpan<ushort> buffer)
    {
        var chars = MemoryMarshal.Cast<ushort, char>(buffer);
        var end = chars.IndexOf('\0');
        return new string(end < 0 ? chars : chars[..end]);
    }
}
