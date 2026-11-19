using System.Net;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Routing;

namespace Ntm.Core.Policy;

public static partial class PolicyValidator
{
    private delegate bool NetworkItemParser<T>(string? text, string path, List<PolicyIssue> issues, out T value);

    // Returns null only when the section is missing (MissingField added); otherwise every defect is appended to issues and the
    // returned NetworkPolicy holds the parts that parsed. Paths are JSON pointers and never carry values.
    internal static NetworkPolicy? ValidateNetwork(NetworkDocument? network, PolicyMode? mode, IReadOnlyList<Guid> vpnAdapterIds,
        DateTimeOffset? authorizationValidUntilUtc, DateTimeOffset nowUtc, List<PolicyIssue> issues)
    {
        if (network is null)
        {
            AddNetworkError(issues, PolicyErrorCode.MissingField, "/network");
            return null;
        }

        var active = mode == PolicyMode.ApprovedRoutes;

        if (network.RequireAuthenticatedDomainNetwork is null)
        {
            AddNetworkError(issues, PolicyErrorCode.MissingField, "/network/requireAuthenticatedDomainNetwork");
        }

        var profiles = ParseNetworkItems<NetworkCategory>(network.AllowedNetworkProfiles, "/network/allowedNetworkProfiles", true, issues,
            TryParseNetworkEnum<NetworkCategory>);
        var approved = ValidateApprovedInterfaces(network.ApprovedInterfaceIds, vpnAdapterIds, issues);
        var protectedPrefixes = ValidateProtectedPrefixes(network.ProtectedPrefixes, issues);
        var dnsSuffixes = ParseNetworkItems<string>(network.ExpectedDnsSuffixes, "/network/expectedDnsSuffixes", false, issues, TryParseNonBlank);
        var gatewayPrefixes = ParseNetworkItems<Cidr>(network.ExpectedGatewayPrefixes, "/network/expectedGatewayPrefixes", false, issues,
            TryParseGatewayPrefix);
        var routeExceptions = ValidateRouteExceptions(network.RouteExceptions, approved, protectedPrefixes, authorizationValidUntilUtc, nowUtc,
            issues);

        if (active)
        {
            ValidateActiveNetwork(network, profiles, protectedPrefixes, routeExceptions, nowUtc, issues);
        }

        return new NetworkPolicy(network.RequireAuthenticatedDomainNetwork ?? false, profiles, approved, protectedPrefixes, routeExceptions,
            dnsSuffixes, gatewayPrefixes);
    }

    // Active mode needs a fully specified identity gate; having no currently active exception is only a warning.
    private static void ValidateActiveNetwork(NetworkDocument network, List<NetworkCategory> profiles, List<ProtectedPrefix> protectedPrefixes,
        List<RouteException> routeExceptions, DateTimeOffset nowUtc, List<PolicyIssue> issues)
    {
        if (!protectedPrefixes.Any(prefix => prefix.Owner == PrefixOwner.Y))
        {
            AddNetworkError(issues, PolicyErrorCode.ProtectedPrefixesMissing, "/network/protectedPrefixes");
        }

        if (network.RequireAuthenticatedDomainNetwork != true)
        {
            AddNetworkError(issues, PolicyErrorCode.DomainNetworkNotRequired, "/network/requireAuthenticatedDomainNetwork");
        }

        if (profiles is not [NetworkCategory.DomainAuthenticated])
        {
            AddNetworkError(issues, PolicyErrorCode.DomainNetworkNotRequired, "/network/allowedNetworkProfiles");
        }

        if (network.ExpectedDnsSuffixes is not { Count: > 0 })
        {
            AddNetworkError(issues, PolicyErrorCode.NetworkIdentityConditionsMissing, "/network/expectedDnsSuffixes");
        }

        if (network.ExpectedGatewayPrefixes is not { Count: > 0 })
        {
            AddNetworkError(issues, PolicyErrorCode.NetworkIdentityConditionsMissing, "/network/expectedGatewayPrefixes");
        }

        if (network.ApprovedInterfaceIds is not { Count: > 0 })
        {
            AddNetworkError(issues, PolicyErrorCode.ApprovedInterfacesMissing, "/network/approvedInterfaceIds");
        }

        if (!routeExceptions.Any(route => route.IsActiveAt(nowUtc)))
        {
            issues.Add(new PolicyIssue(PolicyErrorCode.NoActiveRouteExceptions, IssueSeverity.Warning, "/network/routeExceptions"));
        }
    }

    private static List<Guid> ValidateApprovedInterfaces(IReadOnlyList<string>? ids, IReadOnlyList<Guid> vpnAdapterIds, List<PolicyIssue> issues)
    {
        List<Guid> approved = [];
        if (ids is null)
        {
            AddNetworkError(issues, PolicyErrorCode.MissingField, "/network/approvedInterfaceIds");
            return approved;
        }

        for (var i = 0; i < ids.Count; i++)
        {
            var path = $"/network/approvedInterfaceIds/{i}";
            if (!TryParseNetworkGuid(ids[i], path, issues, out var id))
            {
                continue;
            }

            approved.Add(id);
            if (vpnAdapterIds.Contains(id))
            {
                AddNetworkError(issues, PolicyErrorCode.VpnAdapterAlsoApproved, path);
            }
        }

        return approved;
    }

    private static List<ProtectedPrefix> ValidateProtectedPrefixes(IReadOnlyList<ProtectedPrefixDocument>? documents, List<PolicyIssue> issues)
    {
        List<ProtectedPrefix> prefixes = [];
        if (documents is null)
        {
            AddNetworkError(issues, PolicyErrorCode.MissingField, "/network/protectedPrefixes");
            return prefixes;
        }

        for (var i = 0; i < documents.Count; i++)
        {
            var path = $"/network/protectedPrefixes/{i}";
            if (documents[i] is not { } document)
            {
                AddNetworkError(issues, PolicyErrorCode.MissingField, path);
                continue;
            }

            var hasCidr = TryParseNetworkCidr(document.Cidr, $"{path}/cidr", issues, out var cidr);
            var hasOwner = TryParseNetworkEnum<PrefixOwner>(document.Owner, $"{path}/owner", issues, out var owner);
            if (hasCidr && hasOwner)
            {
                prefixes.Add(new ProtectedPrefix(cidr, owner));
            }
        }

        return prefixes;
    }

    private static List<RouteException> ValidateRouteExceptions(IReadOnlyList<RouteExceptionDocument>? documents, List<Guid> approved,
        List<ProtectedPrefix> protectedPrefixes, DateTimeOffset? authorizationValidUntilUtc, DateTimeOffset nowUtc, List<PolicyIssue> issues)
    {
        List<RouteException> routes = [];
        if (documents is null)
        {
            AddNetworkError(issues, PolicyErrorCode.MissingField, "/network/routeExceptions");
            return routes;
        }

        HashSet<string> ids = new(StringComparer.Ordinal);
        List<Cidr> destinations = [];
        for (var i = 0; i < documents.Count; i++)
        {
            var path = $"/network/routeExceptions/{i}";
            if (documents[i] is not { } document)
            {
                AddNetworkError(issues, PolicyErrorCode.MissingField, path);
                continue;
            }

            if (ValidateRouteException(document, path, approved, protectedPrefixes, ids, destinations, authorizationValidUntilUtc, nowUtc, issues)
                is { } route)
            {
                routes.Add(route);
            }
        }

        return routes;
    }

    // Reports every defect of one exception; returns it only when none was found. ids and destinations hold the earlier exceptions.
    private static RouteException? ValidateRouteException(RouteExceptionDocument route, string path, List<Guid> approved,
        List<ProtectedPrefix> protectedPrefixes, HashSet<string> ids, List<Cidr> destinations, DateTimeOffset? authorizationValidUntilUtc,
        DateTimeOffset nowUtc, List<PolicyIssue> issues)
    {
        var valid = true;

        void Fail(PolicyErrorCode code, string member)
        {
            AddNetworkError(issues, code, $"{path}/{member}");
            valid = false;
        }

        if (route.Id is null)
        {
            Fail(PolicyErrorCode.MissingField, "id");
        }
        else if (!PolicyRules.IsValidId(route.Id))
        {
            Fail(PolicyErrorCode.IdInvalid, "id");
        }
        else if (!ids.Add(route.Id))
        {
            Fail(PolicyErrorCode.DuplicateId, "id");
        }

        if (!TryParseNetworkCidr(route.Cidr, $"{path}/cidr", issues, out var destination))
        {
            valid = false;
        }
        else
        {
            if (RouteSafety.CheckDestination(destination, protectedPrefixes) is { } rejected)
            {
                Fail(rejected switch
                {
                    PlanRejectReason.Ipv6NotSupported => PolicyErrorCode.RouteIpv6NotSupported,
                    PlanRejectReason.CatchAll => PolicyErrorCode.RouteCatchAll,
                    PlanRejectReason.ReservedRange => PolicyErrorCode.RouteReservedRange,
                    PlanRejectReason.OverlapsProtected => PolicyErrorCode.RouteOverlapsProtected,
                    _ => throw new InvalidOperationException("RouteSafety returned a reason outside the destination checks."),
                }, "cidr");
            }
            else if (destinations.Any(earlier => earlier.Overlaps(destination)))
            {
                Fail(PolicyErrorCode.RouteExceptionsOverlap, "cidr");
            }

            destinations.Add(destination);
        }

        valid &= TryParseNetworkEnum<RouteScope>(route.Scope, $"{path}/scope", issues, out var scope);

        if (!TryParseNetworkGuid(route.InterfaceId, $"{path}/interfaceId", issues, out var interfaceId))
        {
            valid = false;
        }
        else if (!approved.Contains(interfaceId))
        {
            Fail(PolicyErrorCode.RouteInterfaceNotApproved, "interfaceId");
        }

        IPAddress? nextHop = null;
        if (route.NextHop is null)
        {
            Fail(PolicyErrorCode.MissingField, "nextHop");
        }
        else if (!IPAddress.TryParse(route.NextHop, out nextHop) || !string.Equals(nextHop.ToString(), route.NextHop, StringComparison.Ordinal)
            || !IpRules.IsUsableUnicastIpv4(nextHop))
        {
            Fail(PolicyErrorCode.NextHopInvalid, "nextHop");
        }

        var hasFrom = TryParseNetworkUtc(route.ValidFromUtc, $"{path}/validFromUtc", issues, out var validFrom);
        var hasUntil = TryParseNetworkUtc(route.ValidUntilUtc, $"{path}/validUntilUtc", issues, out var validUntil);
        valid &= hasFrom && hasUntil;
        if (hasFrom && hasUntil)
        {
            if (validFrom >= validUntil)
            {
                Fail(PolicyErrorCode.RouteValidityInvalid, "validUntilUtc");
            }
            else if (validUntil <= nowUtc)
            {
                issues.Add(new PolicyIssue(PolicyErrorCode.RouteExceptionExpired, IssueSeverity.Warning, $"{path}/validUntilUtc"));
            }

            if (validUntil > authorizationValidUntilUtc)
            {
                Fail(PolicyErrorCode.RouteValidityExceedsAuthorization, "validUntilUtc");
            }
        }

        if (string.IsNullOrWhiteSpace(route.ApprovalReference))
        {
            Fail(PolicyErrorCode.MissingField, "approvalReference");
        }

        return valid && route is { Id: { } id, ApprovalReference: { } reference } && nextHop is not null
            ? new RouteException(id, destination, scope, interfaceId, nextHop, validFrom, validUntil, reference)
            : null;
    }

    // A missing list is a MissingField only when required; each element that fails to parse is reported at "path/index" and skipped.
    private static List<T> ParseNetworkItems<T>(IReadOnlyList<string>? texts, string path, bool required, List<PolicyIssue> issues,
        NetworkItemParser<T> parse)
    {
        List<T> items = [];
        if (texts is null)
        {
            if (required)
            {
                AddNetworkError(issues, PolicyErrorCode.MissingField, path);
            }

            return items;
        }

        for (var i = 0; i < texts.Count; i++)
        {
            if (parse(texts[i], $"{path}/{i}", issues, out var item))
            {
                items.Add(item);
            }
        }

        return items;
    }

    private static bool TryParseNetworkCidr(string? text, string path, List<PolicyIssue> issues, out Cidr cidr)
    {
        cidr = default;
        if (text is null)
        {
            AddNetworkError(issues, PolicyErrorCode.MissingField, path);
            return false;
        }

        if (Cidr.TryParse(text, out cidr, out var error))
        {
            return true;
        }

        AddNetworkError(issues, error == CidrError.NotCanonical ? PolicyErrorCode.CidrNotCanonical : PolicyErrorCode.CidrInvalid, path);
        return false;
    }

    private static bool TryParseNetworkGuid(string? text, string path, List<PolicyIssue> issues, out Guid id)
    {
        id = default;
        if (text is null)
        {
            AddNetworkError(issues, PolicyErrorCode.MissingField, path);
            return false;
        }

        if (PolicyRules.TryParseGuid(text, out id))
        {
            return true;
        }

        AddNetworkError(issues, PolicyErrorCode.InterfaceIdInvalid, path);
        return false;
    }

    private static bool TryParseNetworkEnum<TEnum>(string? text, string path, List<PolicyIssue> issues, out TEnum value) where TEnum : struct, Enum
    {
        value = default;
        if (text is null)
        {
            AddNetworkError(issues, PolicyErrorCode.MissingField, path);
            return false;
        }

        if (PolicyRules.TryParseEnum(text, out value))
        {
            return true;
        }

        AddNetworkError(issues, PolicyErrorCode.UnknownValue, path);
        return false;
    }

    private static bool TryParseNetworkUtc(string? text, string path, List<PolicyIssue> issues, out DateTimeOffset utc)
    {
        utc = default;
        if (text is null)
        {
            AddNetworkError(issues, PolicyErrorCode.MissingField, path);
            return false;
        }

        if (PolicyRules.TryParseUtc(text, out utc))
        {
            return true;
        }

        AddNetworkError(issues, PolicyErrorCode.TimestampInvalid, path);
        return false;
    }

    // A blank entry would match every adapter (DNS suffix, description) or replace a default (service name), so it is refused.
    private static bool TryParseNonBlank(string? text, string path, List<PolicyIssue> issues, out string value)
    {
        value = text ?? string.Empty;
        if (text is null)
        {
            AddNetworkError(issues, PolicyErrorCode.MissingField, path);
            return false;
        }

        if (string.IsNullOrWhiteSpace(text))
        {
            AddNetworkError(issues, PolicyErrorCode.ValueOutOfRange, path);
            return false;
        }

        return true;
    }

    // A prefix shorter than /8 (any family) matches practically every gateway, which would defeat the identity condition.
    private static bool TryParseGatewayPrefix(string? text, string path, List<PolicyIssue> issues, out Cidr prefix)
    {
        if (!TryParseNetworkCidr(text, path, issues, out prefix))
        {
            return false;
        }

        if (prefix.PrefixLength < RouteSafety.MinIpv4PrefixLength)
        {
            AddNetworkError(issues, PolicyErrorCode.ValueOutOfRange, path);
            return false;
        }

        return true;
    }

    private static void AddNetworkError(List<PolicyIssue> issues, PolicyErrorCode code, string path)
        => issues.Add(new PolicyIssue(code, IssueSeverity.Error, path));
}
