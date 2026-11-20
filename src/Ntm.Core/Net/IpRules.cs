using System.Net;
using System.Net.Sockets;

namespace Ntm.Core.Net;

public static class IpRules
{
    private static readonly Cidr ApipaRange = Cidr.Parse("169.254.0.0/16");

    // "This network", loopback, link-local (APIPA), multicast and class E (incl. the limited broadcast address).
    private static readonly Cidr[] ReservedIpv4Ranges =
    [
        Cidr.Parse("0.0.0.0/8"),
        Cidr.Parse("127.0.0.0/8"),
        ApipaRange,
        Cidr.Parse("224.0.0.0/4"),
        Cidr.Parse("240.0.0.0/4"),
    ];

    // 169.254.0.0/16.
    public static bool IsApipa(IPAddress address) => ApipaRange.Contains(address);

    // An IPv4 address outside every reserved range; IPv4-mapped IPv6 addresses are not IPv4.
    public static bool IsUsableUnicastIpv4(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return address.AddressFamily == AddressFamily.InterNetwork && !IsReservedIpv4Range(Cidr.Host(address));
    }

    // True when an IPv4 prefix overlaps any reserved range (so 0.0.0.0/0 and 128.0.0.0/1 are reserved too); false for IPv6.
    public static bool IsReservedIpv4Range(Cidr prefix) => prefix.IsIpv4 && ReservedIpv4Ranges.Any(range => range.Overlaps(prefix));
}
