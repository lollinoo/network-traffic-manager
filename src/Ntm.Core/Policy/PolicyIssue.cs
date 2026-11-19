using Ntm.Core.Codes;

namespace Ntm.Core.Policy;

public enum IssueSeverity { Error, Warning }

public enum PolicyErrorCode
{
    PolicyMissing, PolicySourceUntrusted, PolicySignatureInvalid, PolicyTooLarge, PolicyReadError, PolicyMalformed, UnknownField, MissingField,
    SchemaVersionUnsupported, IdInvalid, DuplicateId, RevisionInvalid, RevisionDowngrade, RevisionNotIncremented, PolicyIdChanged,
    UnknownValue, ValueOutOfRange, TimestampInvalid,
    AuthorizationMissing, AuthorizationExpired, CapabilityMissing, ProtectedPrefixesMissing, DomainNetworkNotRequired,
    NetworkIdentityConditionsMissing, ApprovedInterfacesMissing, InterfaceIdInvalid, VpnAdapterAlsoApproved, VpnSafetyDisabled, VpnVendorUnsupported,
    CidrInvalid, CidrNotCanonical, RouteIpv6NotSupported, RouteCatchAll, RouteReservedRange, RouteOverlapsProtected, RouteExceptionsOverlap,
    RouteInterfaceNotApproved, NextHopInvalid, RouteValidityInvalid, RouteValidityExceedsAuthorization, RouteExceptionExpired, NoActiveRouteExceptions,
    ProbeHostInvalid, ProbePortInvalid, ProbePathInvalid, ProbeProxyNotConfigured, ProxyEndpointInvalid, ProxyEndpointMissing
}

// Path is a JSON pointer, never the offending value.
public sealed record PolicyIssue(PolicyErrorCode Code, IssueSeverity Severity, string Path);

public sealed record PolicyValidationResult(ValidatedPolicy? Policy, IReadOnlyList<PolicyIssue> Issues)
{
    public bool IsValid => Policy is not null;

    public bool IsMissing => Issues.Any(i => i.Code == PolicyErrorCode.PolicyMissing);

    public NtmStatusCode Code => IsValid ? NtmStatusCode.Ok : IsMissing ? NtmStatusCode.NoApproval : NtmStatusCode.PolicyInvalid;
}

public sealed record AcceptedRevision(string PolicyId, long Revision, string ContentSha256, DateTimeOffset AcceptedUtc);
