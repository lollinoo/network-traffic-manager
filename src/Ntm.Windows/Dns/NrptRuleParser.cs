using System.Net;
using System.Net.Sockets;
using Ntm.Core.Inventory;

namespace Ntm.Windows.Dns;

// Pure and type-tolerant: registry values arrive as whatever RegistryKey.GetValue returned (string, string[], int, byte[], null).
// Never throws; anything it cannot read sets HasUnparsedValues so the inventory can report an incomplete NRPT view.
internal static class NrptRuleParser
{
    private static readonly char[] ServerSeparators = [';', ' ', '\t'];

    // Rule is null when no namespace could be read (there is nothing to show).
    internal static (NrptRule? Rule, bool HasUnparsedValues) Parse(NrptSource source, object? name, object? genericDnsServers)
    {
        var unparsed = false;
        var namespaces = new List<string>();
        switch (name)
        {
            case string s:
                AddNamespace(s);
                break;
            case string[] many:
                foreach (var entry in many)
                {
                    // Blank entries inside a MULTI_SZ are padding, not data.
                    if (!string.IsNullOrWhiteSpace(entry))
                    {
                        AddNamespace(entry);
                    }
                }

                break;
        }

        if (namespaces.Count == 0)
        {
            return (null, true);
        }

        var servers = new List<IPAddress>();
        switch (genericDnsServers)
        {
            case null:
                break;
            case string s:
                AddServers(s);
                break;
            case string[] many:
                foreach (var entry in many)
                {
                    // Null/blank entries are padding, like in the namespace list.
                    if (!string.IsNullOrWhiteSpace(entry))
                    {
                        AddServers(entry);
                    }
                }

                break;
            default:
                unparsed = true;
                break;
        }

        return (new NrptRule(namespaces, servers, source), unparsed);

        void AddNamespace(string value)
        {
            var trimmed = value.Trim();
            if (trimmed.Length == 0)
            {
                unparsed = true;
                return;
            }

            namespaces.Add(trimmed);
        }

        void AddServers(string value)
        {
            foreach (var token in value.Split(ServerSeparators, StringSplitOptions.RemoveEmptyEntries))
            {
                if (TryParseAddress(token, out var address))
                {
                    servers.Add(address);
                }
                else
                {
                    unparsed = true;
                }
            }
        }
    }

    // IPAddress.TryParse alone would accept "1" or "10.1" (legacy shorthand); an NRPT server is always a full literal.
    private static bool TryParseAddress(string token, out IPAddress address)
    {
        if (IPAddress.TryParse(token, out var parsed)
            && ((parsed.AddressFamily == AddressFamily.InterNetwork && token.Count(c => c == '.') == 3)
                || (parsed.AddressFamily == AddressFamily.InterNetworkV6 && token.Contains(':', StringComparison.Ordinal))))
        {
            address = parsed;
            return true;
        }

        address = IPAddress.None;
        return false;
    }
}
