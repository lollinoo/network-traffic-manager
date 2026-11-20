using Ntm.Core.Net;
using Ntm.Core.Policy;

namespace Ntm.Core.Vpn;

// TunnelPrefixes = protected prefixes owned by Y.
public sealed record VpnIdentity(
    IReadOnlyList<Guid> AdapterIds, IReadOnlyList<string> ExpectedDescriptions, IReadOnlyList<string> ExpectedServiceNames,
    IReadOnlyList<Cidr> TunnelPrefixes)
{
    // Ivanti Connect Secure / Pulse Secure client service (SCM name); used when the policy lists no service.
    internal const string DefaultServiceName = "PulseSecureService";

    public static VpnIdentity None { get; } = new([], [], [], []);

    public bool IsConfigured => AdapterIds.Count + ExpectedDescriptions.Count + TunnelPrefixes.Count > 0;

    public static VpnIdentity From(ValidatedPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var vpn = policy.Vpn;
        return new VpnIdentity(
            vpn.AdapterIds,
            vpn.ExpectedAdapterDescriptions,
            vpn.ExpectedServiceNames.Count > 0 ? vpn.ExpectedServiceNames : [DefaultServiceName],
            [.. policy.Network.ProtectedPrefixes.Where(p => p.Owner == PrefixOwner.Y).Select(p => p.Prefix)]);
    }
}
