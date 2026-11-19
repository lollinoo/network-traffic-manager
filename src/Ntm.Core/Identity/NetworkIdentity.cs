namespace Ntm.Core.Identity;

public enum IdentityFinding
{
    InterfaceAbsent, InterfaceDown, NoUsableIpv4, IsVpnAdapter, CategoryUnknown, CategoryNotAllowed,
    NotDomainAuthenticated, DnsSuffixMismatch, GatewayNotInExpectedPrefix,
}

public sealed record InterfaceIdentityCheck(Guid InterfaceId, bool Confirmed, IReadOnlyList<IdentityFinding> Findings);

public sealed record NetworkIdentityResult(IReadOnlyList<InterfaceIdentityCheck> Checks)
{
    public static NetworkIdentityResult None { get; } = new([]);

    public bool AnyConfirmed => Checks.Any(c => c.Confirmed);

    public bool IsConfirmed(Guid interfaceId) => Checks.Any(c => c.Confirmed && c.InterfaceId == interfaceId);
}
