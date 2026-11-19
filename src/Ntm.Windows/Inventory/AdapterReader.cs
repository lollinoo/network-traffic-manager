using System.Net;
using System.Runtime.InteropServices;
using Ntm.Core.Inventory;
using Ntm.Windows.Interop;

namespace Ntm.Windows.Inventory;

// Raw copy of one IP_ADAPTER_ADDRESSES node. Everything is managed: the native buffer is freed before this leaves the reader.
internal sealed record AdapterRecord(
    Guid Id, ulong Luid, uint IfIndex, string FriendlyName, string Description, uint IfType, uint TunnelType, int OperStatus,
    bool Ipv4Enabled, bool Ipv6Enabled, uint Ipv4Metric, uint Ipv6Metric,
    IReadOnlyList<InterfaceAddress> Addresses, IReadOnlyList<IPAddress> Gateways, IReadOnlyList<IPAddress> DnsServers,
    string DnsSuffix, IReadOnlyList<string> DnsSearchSuffixes);

// Status is 0 or the first Win32 error met; Adapters holds every node that was read before a failure.
internal sealed record AdapterReadResult(IReadOnlyList<AdapterRecord> Adapters, int Status);

// GetAdaptersAddresses(AF_UNSPEC) with unicast addresses, gateways, DNS servers and all interfaces. Read-only; never throws.
internal static unsafe class AdapterReader
{
    private const int MaxAttempts = 4;
    private const uint InitialSize = 15 * 1024;
    private const uint Slack = 4096;

    public static AdapterReadResult Read()
    {
        if (!InteropGuard.IsSupportedProcess)
        {
            return new AdapterReadResult([], Win32Error.NotSupported);
        }

        var size = InitialSize;
        var status = Win32Error.BufferOverflow;
        for (var attempt = 0; attempt < MaxAttempts; attempt++)
        {
            var buffer = (byte*)NativeMemory.Alloc(size);
            try
            {
                status = (int)IpHlpApi.GetAdaptersAddresses(SockAddr.AfUnspec, IpHlpApi.AdapterFlags, 0, (IP_ADAPTER_ADDRESSES*)buffer, ref size);
                if (status == Win32Error.Success)
                {
                    return Parse((IP_ADAPTER_ADDRESSES*)buffer);
                }

                if (status == Win32Error.NoData)
                {
                    return new AdapterReadResult([], Win32Error.Success);
                }

                if (status != Win32Error.BufferOverflow)
                {
                    break;
                }

                // The required size can grow between two calls.
                size += Slack;
            }
            finally
            {
                NativeMemory.Free(buffer);
            }
        }

        return new AdapterReadResult([], status);
    }

    private static AdapterReadResult Parse(IP_ADAPTER_ADDRESSES* first)
    {
        var adapters = new List<AdapterRecord>();
        var status = Win32Error.Success;
        for (var node = first; node is not null; node = node->Next)
        {
            // A node shorter than the layout we compile against must not be dereferenced.
            if (!InteropGuard.IsAdapterNodeLengthValid(node->Length))
            {
                return new AdapterReadResult(adapters, Win32Error.NotSupported);
            }

            if (!TryReadId(node, out var id, out var idStatus))
            {
                status = status == Win32Error.Success ? idStatus : status;
                continue;
            }

            adapters.Add(new AdapterRecord(
                id, node->Luid, node->IfIndex, Text(node->FriendlyName), Text(node->Description),
                node->IfType, (uint)node->TunnelType, node->OperStatus,
                (node->Flags & IpHlpApi.FlagIpv4Enabled) != 0, (node->Flags & IpHlpApi.FlagIpv6Enabled) != 0,
                node->Ipv4Metric, node->Ipv6Metric,
                Unicast(node->FirstUnicastAddress), Addresses(node->FirstGatewayAddress), Addresses(node->FirstDnsServerAddress),
                Text(node->DnsSuffix), Suffixes(node->FirstDnsSuffix)));
        }

        return new AdapterReadResult(adapters, status);
    }

    // AdapterName is the "{GUID}" string; when it does not parse, the LUID gives the same GUID.
    private static bool TryReadId(IP_ADAPTER_ADDRESSES* node, out Guid id, out int status)
    {
        status = Win32Error.Success;
        if (node->AdapterName is not null && Guid.TryParse(Marshal.PtrToStringAnsi((nint)node->AdapterName), out id) && id != Guid.Empty)
        {
            return true;
        }

        var luid = node->Luid;
        Guid converted;
        status = (int)IpHlpApi.ConvertInterfaceLuidToGuid(&luid, &converted);
        id = converted;
        if (status == Win32Error.Success && id != Guid.Empty)
        {
            return true;
        }

        status = status == Win32Error.Success ? Win32Error.InvalidParameter : status;
        return false;
    }

    private static string Text(char* value) => value is null ? string.Empty : new string(value);

    private static List<InterfaceAddress> Unicast(IP_ADAPTER_UNICAST_ADDRESS* node)
    {
        var list = new List<InterfaceAddress>();
        for (; node is not null; node = node->Next)
        {
            if (SockAddr.ToIPAddress(in node->Address) is { } address)
            {
                list.Add(new InterfaceAddress(address, node->OnLinkPrefixLength));
            }
        }

        return list;
    }

    private static List<IPAddress> Addresses(IP_ADAPTER_SOCKADDR_NODE* node)
    {
        var list = new List<IPAddress>();
        for (; node is not null; node = node->Next)
        {
            if (SockAddr.ToIPAddress(in node->Address) is { } address)
            {
                list.Add(address);
            }
        }

        return list;
    }

    private static List<string> Suffixes(IP_ADAPTER_DNS_SUFFIX* node)
    {
        var list = new List<string>();
        for (; node is not null; node = node->Next)
        {
            var suffix = IpHlpApi.SuffixString(node);
            if (suffix.Length > 0)
            {
                list.Add(suffix);
            }
        }

        return list;
    }
}
