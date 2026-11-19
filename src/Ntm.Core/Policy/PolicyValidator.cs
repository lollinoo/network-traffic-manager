using System.Diagnostics.CodeAnalysis;
using System.Globalization;

namespace Ntm.Core.Policy;

// Root validator (SPEC 9.2): schema, ids, revision, authorization, vpn, browser, logging. The network and health sections live in
// the partial files. Every section validator returns null only when the section is missing (MissingField added); any other problem
// adds an Error issue and still returns a best-effort value, so the policy is built (and trusted) only when no Error issue exists.
public static partial class PolicyValidator
{
    private const int SupportedSchemaVersion = 1;
    private const string SupportedVpnVendor = "Ivanti";
    private const int MaxProxyHostLabelLength = 63;
    private const int MaxPort = 65535;
    private const int MaxPortDigits = 5;
    private const int MinRetentionDays = 1;
    private const int MaxRetentionDays = 365;
    private const int MinLogMiB = 1;
    private const int MaxLogMiB = 1024;

    public static PolicyValidationResult Validate(PolicyDocument document, string contentSha256, AcceptedRevision? lastAccepted,
        DateTimeOffset nowUtc)
    {
        var issues = new List<PolicyIssue>();

        if (HasRootValue(document.SchemaVersion, "/schemaVersion", issues) && document.SchemaVersion != SupportedSchemaVersion)
        {
            AddRootIssue(issues, PolicyErrorCode.SchemaVersionUnsupported, "/schemaVersion");
        }

        if (HasRootValue(document.PolicyId, "/policyId", issues) && !PolicyRules.IsValidId(document.PolicyId))
        {
            AddRootIssue(issues, PolicyErrorCode.IdInvalid, "/policyId");
        }

        if (HasRootValue(document.Revision, "/revision", issues) && document.Revision < 1)
        {
            AddRootIssue(issues, PolicyErrorCode.RevisionInvalid, "/revision");
        }

        CheckAntiRollback(document, contentSha256, lastAccepted, issues);

        var mode = ParseRootEnum<PolicyMode>(document.Mode, "/mode", issues);
        HasRootValue(document.KillSwitch, "/killSwitch", issues);

        var authorization = ValidateAuthorization(document.Authorization, mode, issues);
        var vpn = ValidateVpn(document.Vpn, mode, issues);
        var network = ValidateNetwork(document.Network, mode, vpn?.AdapterIds ?? [], authorization?.ValidUntilUtc, nowUtc, issues);
        var browser = ValidateBrowser(document.Browser, issues);
        var health = ValidateHealth(document.Health, browser, issues);
        var logging = ValidateLogging(document.Logging, issues);

        if (issues.Exists(i => i.Severity == IssueSeverity.Error)
            || document.PolicyId is not { } policyId
            || document.Revision is not { } revision
            || document.KillSwitch is not { } killSwitch
            || mode is not { } policyMode
            || authorization is null || network is null || vpn is null || browser is null || health is null || logging is null)
        {
            return new PolicyValidationResult(null, issues);
        }

        var policy = new ValidatedPolicy
        {
            SchemaVersion = SupportedSchemaVersion,
            PolicyId = policyId,
            Revision = revision,
            Mode = policyMode,
            KillSwitch = killSwitch,
            ContentSha256 = contentSha256,
            Authorization = authorization,
            Network = network,
            Vpn = vpn,
            Browser = browser,
            Health = health,
            Logging = logging,
            Warnings = [.. issues.Where(i => i.Severity == IssueSeverity.Warning)],
        };
        return new PolicyValidationResult(policy, issues);
    }

    // Revisions are only comparable within one policyId, and a switch of id would let an old revision back in (A5 -> B1 -> A3), so a
    // different id fails closed. IT changes the id by resetting the accepted-revision state, the same admin-only path as a downgrade.
    private static void CheckAntiRollback(PolicyDocument document, string contentSha256, AcceptedRevision? lastAccepted,
        List<PolicyIssue> issues)
    {
        if (lastAccepted is null || document.PolicyId is not { } policyId || document.Revision is not { } revision)
        {
            return;
        }

        if (!string.Equals(policyId, lastAccepted.PolicyId, StringComparison.Ordinal))
        {
            AddRootIssue(issues, PolicyErrorCode.PolicyIdChanged, "/policyId");
        }
        else if (revision < lastAccepted.Revision)
        {
            AddRootIssue(issues, PolicyErrorCode.RevisionDowngrade, "/revision");
        }
        else if (revision == lastAccepted.Revision
            && !string.Equals(contentSha256, lastAccepted.ContentSha256, StringComparison.OrdinalIgnoreCase))
        {
            AddRootIssue(issues, PolicyErrorCode.RevisionNotIncremented, "/revision");
        }
    }

    private static AuthorizationInfo? ValidateAuthorization(AuthorizationDocument? authorization, PolicyMode? mode, List<PolicyIssue> issues)
    {
        if (authorization is null)
        {
            AddRootIssue(issues, PolicyErrorCode.MissingField, "/authorization");
            return null;
        }

        DateTimeOffset? validUntilUtc = null;
        if (authorization.ValidUntilUtc is not null)
        {
            if (PolicyRules.TryParseUtc(authorization.ValidUntilUtc, out var parsed))
            {
                validUntilUtc = parsed;
            }
            else
            {
                AddRootIssue(issues, PolicyErrorCode.TimestampInvalid, "/authorization/validUntilUtc");
            }
        }

        var capabilities = new HashSet<Capability>();
        if (authorization.ApprovedCapabilities is null)
        {
            AddRootIssue(issues, PolicyErrorCode.MissingField, "/authorization/approvedCapabilities");
        }
        else
        {
            for (var i = 0; i < authorization.ApprovedCapabilities.Count; i++)
            {
                if (PolicyRules.TryParseEnum<Capability>(authorization.ApprovedCapabilities[i], out var capability))
                {
                    capabilities.Add(capability);
                }
                else
                {
                    AddRootIssue(issues, PolicyErrorCode.UnknownValue, $"/authorization/approvedCapabilities/{i}");
                }
            }
        }

        // Active mode only; an expired authorization is not an error here (ModeResolver downgrades it).
        if (mode == PolicyMode.ApprovedRoutes)
        {
            if (string.IsNullOrWhiteSpace(authorization.Reference))
            {
                AddRootIssue(issues, PolicyErrorCode.AuthorizationMissing, "/authorization/reference");
            }

            if (authorization.ValidUntilUtc is null)
            {
                AddRootIssue(issues, PolicyErrorCode.AuthorizationMissing, "/authorization/validUntilUtc");
            }

            if (authorization.ApprovedCapabilities is not null && !capabilities.Contains(Capability.ApprovedRoutes))
            {
                AddRootIssue(issues, PolicyErrorCode.CapabilityMissing, "/authorization/approvedCapabilities");
            }
        }
        else if (authorization.Reference is { } reference && string.IsNullOrWhiteSpace(reference))
        {
            // Null is allowed outside active mode, an empty reference is not (schema: minLength 1).
            AddRootIssue(issues, PolicyErrorCode.ValueOutOfRange, "/authorization/reference");
        }

        return new AuthorizationInfo(authorization.Reference, validUntilUtc, capabilities);
    }

    private static VpnPolicy? ValidateVpn(VpnDocument? vpn, PolicyMode? mode, List<PolicyIssue> issues)
    {
        if (vpn is null)
        {
            AddRootIssue(issues, PolicyErrorCode.MissingField, "/vpn");
            return null;
        }

        if (HasRootValue(vpn.Vendor, "/vpn/vendor", issues) && vpn.Vendor != SupportedVpnVendor)
        {
            AddRootIssue(issues, PolicyErrorCode.VpnVendorUnsupported, "/vpn/vendor");
        }

        HasRootValue(vpn.RequireKnownStateForChanges, "/vpn/requireKnownStateForChanges", issues);
        HasRootValue(vpn.StopOnConflict, "/vpn/stopOnConflict", issues);
        if (mode == PolicyMode.ApprovedRoutes)
        {
            if (vpn.RequireKnownStateForChanges is false)
            {
                AddRootIssue(issues, PolicyErrorCode.VpnSafetyDisabled, "/vpn/requireKnownStateForChanges");
            }

            if (vpn.StopOnConflict is false)
            {
                AddRootIssue(issues, PolicyErrorCode.VpnSafetyDisabled, "/vpn/stopOnConflict");
            }
        }

        var adapterIds = ParseNetworkItems<Guid>(vpn.AdapterIds, "/vpn/adapterIds", false, issues, TryParseNetworkGuid);
        var descriptions = ParseNetworkItems<string>(vpn.ExpectedAdapterDescriptions, "/vpn/expectedAdapterDescriptions", false, issues,
            TryParseNonBlank);
        var serviceNames = ParseNetworkItems<string>(vpn.ExpectedServiceNames, "/vpn/expectedServiceNames", false, issues, TryParseNonBlank);

        return new VpnPolicy(vpn.Vendor ?? "", vpn.RequireKnownStateForChanges ?? false, vpn.StopOnConflict ?? false, adapterIds,
            descriptions, serviceNames);
    }

    private static BrowserPolicy? ValidateBrowser(BrowserDocument? browser, List<PolicyIssue> issues)
    {
        if (browser is null)
        {
            AddRootIssue(issues, PolicyErrorCode.MissingField, "/browser");
            return null;
        }

        HasRootValue(browser.ManagedByGpo, "/browser/managedByGpo", issues);
        HasRootValue(browser.ProxyExpected, "/browser/proxyExpected", issues);

        ProxyEndpoint? endpoint = null;
        if (browser.ApprovedProxyEndpoint is null)
        {
            if (browser.ProxyExpected is true)
            {
                AddRootIssue(issues, PolicyErrorCode.ProxyEndpointMissing, "/browser/approvedProxyEndpoint");
            }
        }
        else if (!TryParseProxyEndpoint(browser.ApprovedProxyEndpoint, out endpoint))
        {
            AddRootIssue(issues, PolicyErrorCode.ProxyEndpointInvalid, "/browser/approvedProxyEndpoint");
        }

        return new BrowserPolicy(browser.ManagedByGpo ?? false, browser.ProxyExpected ?? false, endpoint);
    }

    private static LoggingPolicy? ValidateLogging(LoggingDocument? logging, List<PolicyIssue> issues)
    {
        if (logging is null)
        {
            AddRootIssue(issues, PolicyErrorCode.MissingField, "/logging");
            return null;
        }

        var level = ParseRootEnum<PolicyLogLevel>(logging.Level, "/logging/level", issues);
        var retentionDays = RequireRootRange(logging.RetentionDays, MinRetentionDays, MaxRetentionDays, "/logging/retentionDays", issues);
        var maxLocalLogMiB = RequireRootRange(logging.MaxLocalLogMiB, MinLogMiB, MaxLogMiB, "/logging/maxLocalLogMiB", issues);
        return new LoggingPolicy(level ?? default, retentionDays, maxLocalLogMiB);
    }

    // "host:port" only: no scheme, no path, no userinfo; host is [A-Za-z0-9.-] labels of at most 63 characters, port 1..65535 in at most 5 digits.
    private static bool TryParseProxyEndpoint(string value, [NotNullWhen(true)] out ProxyEndpoint? endpoint)
    {
        endpoint = null;
        var parts = value.Split(':');
        if (parts.Length != 2
            || !parts[0].Split('.').All(IsValidProxyHostLabel)
            || parts[1].Length > MaxPortDigits
            || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var port)
            || port is < 1 or > MaxPort)
        {
            return false;
        }

        endpoint = new ProxyEndpoint(parts[0], port);
        return true;
    }

    private static bool IsValidProxyHostLabel(string label)
        => label.Length is >= 1 and <= MaxProxyHostLabelLength && label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-');

    // True when the value is present; otherwise adds MissingField.
    private static bool HasRootValue<T>(T? value, string path, List<PolicyIssue> issues)
    {
        if (value is not null)
        {
            return true;
        }

        AddRootIssue(issues, PolicyErrorCode.MissingField, path);
        return false;
    }

    // Null when missing (MissingField added) or not an exact enum member name (UnknownValue added).
    private static TEnum? ParseRootEnum<TEnum>(string? value, string path, List<PolicyIssue> issues) where TEnum : struct, Enum
    {
        if (!HasRootValue(value, path, issues))
        {
            return null;
        }

        if (PolicyRules.TryParseEnum<TEnum>(value, out var parsed))
        {
            return parsed;
        }

        AddRootIssue(issues, PolicyErrorCode.UnknownValue, path);
        return null;
    }

    private static int RequireRootRange(int? value, int min, int max, string path, List<PolicyIssue> issues)
    {
        if (!HasRootValue(value, path, issues))
        {
            return 0;
        }

        if (value < min || value > max)
        {
            AddRootIssue(issues, PolicyErrorCode.ValueOutOfRange, path);
        }

        return value.GetValueOrDefault();
    }

    private static void AddRootIssue(List<PolicyIssue> issues, PolicyErrorCode code, string path,
        IssueSeverity severity = IssueSeverity.Error)
        => issues.Add(new PolicyIssue(code, severity, path));
}
