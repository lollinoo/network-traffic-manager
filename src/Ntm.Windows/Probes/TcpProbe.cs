using System.Net;
using System.Net.Sockets;

namespace Ntm.Windows.Probes;

// Connects to each resolved address in order until one succeeds, then closes without sending data.
// Throws the last connect failure (SocketException) or a DNS failure.
internal static class TcpProbe
{
    public static async Task ConnectAsync(string host, int port, CancellationToken ct)
    {
        var addresses = await DnsProbe.ResolveAsync(host, ct).ConfigureAwait(false);
        SocketException? last = null;
        foreach (var address in addresses)
        {
            using var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                await socket.ConnectAsync(new IPEndPoint(address, port), ct).ConfigureAwait(false);
                return;
            }
            catch (SocketException ex)
            {
                last = ex;
            }
        }

        throw last!;
    }
}
