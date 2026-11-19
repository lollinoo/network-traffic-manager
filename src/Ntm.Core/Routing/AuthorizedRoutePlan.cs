using Ntm.Core.Policy;

namespace Ntm.Core.Routing;

// SPEC 10.4: no public ctor, no setters, never deserialisable.
public sealed class AuthorizedRoutePlan
{
    internal AuthorizedRoutePlan(RoutePlan plan, IReadOnlyList<PlannedRouteOp> operations, IReadOnlyList<ProbeTarget> verificationProbes,
        TimeSpan probeTimeout, long networkGeneration, DateTimeOffset expiresUtc)
    {
        PlanId = plan.PlanId;
        PolicyId = plan.PolicyId;
        PolicyRevision = plan.PolicyRevision;
        NetworkGeneration = networkGeneration;
        ExpiresUtc = expiresUtc;
        // Copies: the caller's (mutable) lists must not stay reachable through the issued plan.
        Operations = [.. operations];
        VerificationProbes = [.. verificationProbes];
        ProbeTimeout = probeTimeout;
    }

    public Guid PlanId { get; }

    public string PolicyId { get; }

    public long PolicyRevision { get; }

    public long NetworkGeneration { get; }

    public DateTimeOffset ExpiresUtc { get; }

    // Remove ops first, then Add; nothing else.
    public IReadOnlyList<PlannedRouteOp> Operations { get; }

    // Service-context targets only.
    public IReadOnlyList<ProbeTarget> VerificationProbes { get; }

    public TimeSpan ProbeTimeout { get; }
}

public sealed record AuthorizationResult(RoutePlan Plan, AuthorizedRoutePlan? Authorized);
