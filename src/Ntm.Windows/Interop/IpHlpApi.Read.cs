using System.Runtime.InteropServices;

namespace Ntm.Windows.Interop;

// Read-only IP Helper imports. All return the Win32 status directly (NETIO_STATUS), so SetLastError is not needed.
// Write imports live only in IpHlpApi.Write.cs (IpHlpApiWrite).
internal static unsafe partial class IpHlpApi
{
    private const string Lib = "iphlpapi.dll";

    // GAA_FLAG_SKIP_ANYCAST | SKIP_MULTICAST | INCLUDE_PREFIX | INCLUDE_GATEWAYS | INCLUDE_ALL_INTERFACES
    internal const uint AdapterFlags = 0x2 | 0x4 | 0x10 | 0x80 | 0x100;

    [LibraryImport(Lib)]
    internal static partial uint GetAdaptersAddresses(uint family, uint flags, nint reserved, IP_ADAPTER_ADDRESSES* adapterAddresses, ref uint sizePointer);

    // The returned table must be released with FreeMibTable.
    [LibraryImport(Lib)]
    internal static partial uint GetIpForwardTable2(ushort family, out MIB_IPFORWARD_TABLE2* table);

    // The returned table must be released with FreeMibTable.
    [LibraryImport(Lib)]
    internal static partial uint GetIpInterfaceTable(ushort family, out MIB_IPINTERFACE_TABLE* table);

    // Every interface, filter modules included. The returned table must be released with FreeMibTable.
    [LibraryImport(Lib)]
    internal static partial uint GetIfTable2(out MIB_IF_TABLE2* table);

    [LibraryImport(Lib)]
    internal static partial void FreeMibTable(void* memory);

    // Pure lookup, no packets are sent. interfaceLuid and sourceAddress may be null; addressSortOptions is unused (0).
    [LibraryImport(Lib)]
    internal static partial uint GetBestRoute2(ulong* interfaceLuid, uint interfaceIndex, SOCKADDR_INET* sourceAddress, SOCKADDR_INET* destinationAddress, uint addressSortOptions, MIB_IPFORWARD_ROW2* bestRoute, SOCKADDR_INET* bestSourceAddress);

    [LibraryImport(Lib)]
    internal static partial uint ConvertInterfaceLuidToGuid(ulong* interfaceLuid, Guid* interfaceGuid);
}
