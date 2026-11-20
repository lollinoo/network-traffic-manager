using System.Security.Cryptography;
using System.Text;
using Ntm.Core.Serialization;

namespace Ntm.Core.Inventory;

public static class SnapshotFingerprint
{
    // SHA-256 (lower-case hex) of the compact serialization of a copy without volatile or order-dependent content:
    // no capture time, no route ages, interfaces and routes in a canonical order.
    public static string Compute(NetworkSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        var normalised = snapshot with
        {
            CapturedUtc = default,
            Interfaces = [.. snapshot.Interfaces.OrderBy(i => i.Id)],
            Routes =
            [
                .. snapshot.Routes
                    .Select(r => r with { AgeSeconds = 0 })
                    .OrderBy(r => r.Destination)
                    .ThenBy(r => r.NextHop.ToString(), StringComparer.Ordinal)
                    .ThenBy(r => r.InterfaceLuid),
            ],
        };

        return Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(CoreJson.SerializeSnapshot(normalised, indented: false))));
    }
}
