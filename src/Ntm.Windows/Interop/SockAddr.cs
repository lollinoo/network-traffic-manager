using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Ntm.Windows.Interop;

// SOCKADDR_INET union (28 bytes): sockaddr_in / sockaddr_in6 share family and port; the address starts at 4 (v4) or 8 (v6).
[StructLayout(LayoutKind.Explicit, Size = 28)]
internal struct SOCKADDR_INET
{
    [FieldOffset(0)] public ushort si_family;
    [FieldOffset(2)] public ushort Port;
    [FieldOffset(4)] public uint Ipv4Address;
    [FieldOffset(4)] public uint Ipv6FlowInfo;
    [FieldOffset(8)] public Bytes16 Ipv6Address;
    [FieldOffset(24)] public uint Ipv6ScopeId;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct SOCKET_ADDRESS
{
    // points at a sockaddr_in (16 bytes) or sockaddr_in6 (28 bytes); iSockaddrLength says which
    public byte* lpSockaddr;
    public int iSockaddrLength;
}

[StructLayout(LayoutKind.Sequential)]
internal struct IP_ADDRESS_PREFIX
{
    public SOCKADDR_INET Prefix;
    public byte PrefixLength;
}

internal static class SockAddr
{
    internal const ushort AfUnspec = 0;
    internal const ushort AfInet = 2;
    internal const ushort AfInet6 = 23;

    // IPv4 bytes are stored in network order; on the little-endian hosts we support the in-memory bytes equal the uint's byte sequence.
    internal static SOCKADDR_INET FromIPv4(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            throw new ArgumentException("An IPv4 address is required.", nameof(address));
        }

        SOCKADDR_INET result = default;
        result.si_family = AfInet;
        Span<byte> bytes = stackalloc byte[4];
        address.TryWriteBytes(bytes, out _);
        result.Ipv4Address = MemoryMarshal.Read<uint>(bytes);
        return result;
    }

    internal static SOCKADDR_INET FromIPv6(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            throw new ArgumentException("An IPv6 address is required.", nameof(address));
        }

        SOCKADDR_INET result = default;
        result.si_family = AfInet6;
        address.TryWriteBytes(result.Ipv6Address, out _);
        result.Ipv6ScopeId = (uint)address.ScopeId;
        return result;
    }

    internal static SOCKADDR_INET FromIPAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return address.AddressFamily == AddressFamily.InterNetworkV6 ? FromIPv6(address) : FromIPv4(address);
    }

    internal static IPAddress? ToIPAddress(in SOCKADDR_INET value)
    {
        return ToIPAddress(MemoryMarshal.AsBytes(new ReadOnlySpan<SOCKADDR_INET>(in value)));
    }

    // Bounds-checked reader over a raw sockaddr_in (>= 8 bytes) or sockaddr_in6 (>= 24 bytes, scope id when 28).
    // Unknown family or a truncated buffer yields null; it never reads past the span.
    internal static IPAddress? ToIPAddress(ReadOnlySpan<byte> sockaddr)
    {
        if (sockaddr.Length < 2)
        {
            return null;
        }

        ushort family = MemoryMarshal.Read<ushort>(sockaddr);
        if (family == AfInet && sockaddr.Length >= 8)
        {
            return new IPAddress(sockaddr.Slice(4, 4));
        }

        if (family == AfInet6 && sockaddr.Length >= 24)
        {
            long scope = sockaddr.Length >= 28 ? MemoryMarshal.Read<uint>(sockaddr[24..]) : 0;
            return new IPAddress(sockaddr.Slice(8, 16), scope);
        }

        return null;
    }

    internal static unsafe IPAddress? ToIPAddress(in SOCKET_ADDRESS value)
    {
        if (value.lpSockaddr is null || value.iSockaddrLength <= 0)
        {
            return null;
        }

        return ToIPAddress(new ReadOnlySpan<byte>(value.lpSockaddr, value.iSockaddrLength));
    }

    // True for an unspecified family or an all-zero address: the "on-link" next hop of a route row.
    internal static bool IsZero(in SOCKADDR_INET value)
    {
        return value.si_family switch
        {
            AfInet => value.Ipv4Address == 0,
            AfInet6 => ((ReadOnlySpan<byte>)value.Ipv6Address).IndexOfAnyExcept((byte)0) < 0,
            _ => true,
        };
    }
}
