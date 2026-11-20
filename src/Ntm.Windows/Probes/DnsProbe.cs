using System.Net;
using System.Net.Sockets;

namespace Ntm.Windows.Probes;

// OS resolver (honours NRPT, hosts file and suffix search). Throws SocketException on failure.
internal static class DnsProbe
{
    public static async Task<IPAddress[]> ResolveAsync(string host, CancellationToken ct)
    {
        var addresses = await System.Net.Dns.GetHostAddressesAsync(host, AddressFamily.Unspecified, ct).ConfigureAwait(false);
        return addresses.Length > 0 ? addresses : throw new SocketException((int)SocketError.NoData);
    }
}
