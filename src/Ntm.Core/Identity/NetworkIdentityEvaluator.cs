using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Policy;

namespace Ntm.Core.Identity;

// SPEC 7.3: confirms the identity of network X per approved interface from OS facts only. Interface names, descriptions and
// SSIDs never confirm anything (a description listed by IT only EXCLUDES a VPN adapter). An interface is confirmed if and only if
// no finding applies.
public static class NetworkIdentityEvaluator
{
    // IfType 131 = IF_TYPE_TUNNEL.
    private const uint TunnelIfType = 131;

    // A VPN adapter is never network X, and the planner never captures its resolvers. vpn.adapterIds is optional, so a tunnel
    // (IfType 131 or any TunnelType) or an exact (case-insensitive) vpn.expectedAdapterDescriptions match counts as well.
    internal static bool IsVpnInterface(NetworkInterfaceInfo nic, VpnPolicy vpn) =>
        vpn.AdapterIds.Contains(nic.Id) || nic.IfType == TunnelIfType || nic.TunnelType != 0
        || vpn.ExpectedAdapterDescriptions.Contains(nic.Description, StringComparer.OrdinalIgnoreCase);

    public static NetworkIdentityResult Evaluate(NetworkSnapshot snapshot, ValidatedPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(policy);

        return new NetworkIdentityResult([.. policy.Network.ApprovedInterfaceIds.Select(id => Check(snapshot.InterfaceById(id), id, policy))]);
    }

    private static InterfaceIdentityCheck Check(NetworkInterfaceInfo? nic, Guid interfaceId, ValidatedPolicy policy)
    {
        var findings = Findings(nic, policy);
        return new InterfaceIdentityCheck(interfaceId, findings.Length == 0, findings);
    }

    private static IdentityFinding[] Findings(NetworkInterfaceInfo? nic, ValidatedPolicy policy)
    {
        if (nic is null)
        {
            return [IdentityFinding.InterfaceAbsent];
        }

        var network = policy.Network;
        List<IdentityFinding> findings = [];

        if (nic.OperStatus != OperStatus.Up)
        {
            findings.Add(IdentityFinding.InterfaceDown);
        }

        if (!nic.Addresses.Any(a => IpRules.IsUsableUnicastIpv4(a.Address)))
        {
            findings.Add(IdentityFinding.NoUsableIpv4);
        }

        if (IsVpnInterface(nic, policy.Vpn))
        {
            findings.Add(IdentityFinding.IsVpnAdapter);
        }

        if (nic.Category is not { } category)
        {
            findings.Add(IdentityFinding.CategoryUnknown);
        }
        else
        {
            if (!network.AllowedNetworkProfiles.Contains(category))
            {
                findings.Add(IdentityFinding.CategoryNotAllowed);
            }

            if (network.RequireAuthenticatedDomainNetwork && category != NetworkCategory.DomainAuthenticated)
            {
                findings.Add(IdentityFinding.NotDomainAuthenticated);
            }
        }

        if (network.ExpectedDnsSuffixes.Count > 0 && !network.ExpectedDnsSuffixes.Any(s => MatchesSuffix(nic.DnsSuffix, s)))
        {
            findings.Add(IdentityFinding.DnsSuffixMismatch);
        }

        if (network.ExpectedGatewayPrefixes.Count > 0
            && !nic.Gateways.Any(g => network.ExpectedGatewayPrefixes.Any(p => p.Contains(g))))
        {
            findings.Add(IdentityFinding.GatewayNotInExpectedPrefix);
        }

        return [.. findings];
    }

    // Case-insensitive: equal to the expected suffix or a subdomain of it, on a label boundary.
    private static bool MatchesSuffix(string actual, string expected) =>
        actual.Equals(expected, StringComparison.OrdinalIgnoreCase)
        || actual.EndsWith('.' + expected, StringComparison.OrdinalIgnoreCase);
}
