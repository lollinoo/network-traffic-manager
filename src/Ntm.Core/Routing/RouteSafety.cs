using Ntm.Core.Net;
using Ntm.Core.Policy;

namespace Ntm.Core.Routing;

// Single source of route invariants: used by the policy validator, the planner and the executor.
public static class RouteSafety
{
    public const int MinIpv4PrefixLength = 8;

    // First violated invariant, or null when the destination may be routed. Order: family, catch-all, reserved, protected overlap.
    public static PlanRejectReason? CheckDestination(Cidr destination, IReadOnlyList<ProtectedPrefix> protectedPrefixes)
    {
        ArgumentNullException.ThrowIfNull(protectedPrefixes);

        if (!destination.IsIpv4)
        {
            return PlanRejectReason.Ipv6NotSupported;
        }

        if (destination.PrefixLength < MinIpv4PrefixLength)
        {
            return PlanRejectReason.CatchAll;
        }

        if (IpRules.IsReservedIpv4Range(destination))
        {
            return PlanRejectReason.ReservedRange;
        }

        return protectedPrefixes.Any(protectedPrefix => protectedPrefix.Prefix.Overlaps(destination)) ? PlanRejectReason.OverlapsProtected : null;
    }
}
