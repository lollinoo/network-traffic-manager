using System.Net;
using Ntm.Core.Inventory;

namespace Ntm.Core.Policy;

public static partial class PolicyValidator
{
    private const int MinProbeIntervalSeconds = 10;
    private const int MaxProbeIntervalSeconds = 3600;
    private const int MinProbeTimeoutSeconds = 1;
    private const int MaxProbeTimeoutSeconds = 30;
    private const int MaxHostnameLength = 253;
    private const int MaxHostLabelLength = 63;

    // Returns null only when the section is missing (MissingField added). Any other problem adds an Error issue and still returns
    // a best-effort policy; the root validator builds ValidatedPolicy only when no Error issue exists, so it is never trusted then.
    internal static HealthPolicy? ValidateHealth(HealthDocument? health, BrowserPolicy? browser, List<PolicyIssue> issues)
    {
        if (health is null)
        {
            AddHealthError(issues, PolicyErrorCode.MissingField, "/health");
            return null;
        }

        var interval = health.ProbeIntervalSeconds;
        var intervalInRange = interval is >= MinProbeIntervalSeconds and <= MaxProbeIntervalSeconds;
        if (interval is null)
        {
            AddHealthError(issues, PolicyErrorCode.MissingField, "/health/probeIntervalSeconds");
        }
        else if (!intervalInRange)
        {
            AddHealthError(issues, PolicyErrorCode.ValueOutOfRange, "/health/probeIntervalSeconds");
        }

        // The timeout is compared with the interval only when the interval itself is valid, to avoid a second issue for one mistake.
        var timeout = health.ProbeTimeoutSeconds;
        if (timeout is null)
        {
            AddHealthError(issues, PolicyErrorCode.MissingField, "/health/probeTimeoutSeconds");
        }
        else if (timeout is < MinProbeTimeoutSeconds or > MaxProbeTimeoutSeconds || (intervalInRange && timeout >= interval))
        {
            AddHealthError(issues, PolicyErrorCode.ValueOutOfRange, "/health/probeTimeoutSeconds");
        }

        var targets = new List<ProbeTarget>();
        if (health.Targets is null)
        {
            AddHealthError(issues, PolicyErrorCode.MissingField, "/health/targets");
        }
        else
        {
            var seenIds = new HashSet<string>(StringComparer.Ordinal);
            for (var i = 0; i < health.Targets.Count; i++)
            {
                var path = $"/health/targets/{i}";
                if (health.Targets[i] is { } target)
                {
                    targets.Add(BuildProbeTarget(target, path, browser, seenIds, issues));
                }
                else
                {
                    AddHealthError(issues, PolicyErrorCode.MissingField, path);
                }
            }
        }

        return new HealthPolicy(interval ?? 0, timeout ?? 0, targets);
    }

    private static ProbeTarget BuildProbeTarget(ProbeTargetDocument target, string path, BrowserPolicy? browser, HashSet<string> seenIds,
        List<PolicyIssue> issues)
    {
        var id = target.Id ?? "";
        if (target.Id is null)
        {
            AddHealthError(issues, PolicyErrorCode.MissingField, path + "/id");
        }
        else if (!PolicyRules.IsValidId(id))
        {
            AddHealthError(issues, PolicyErrorCode.IdInvalid, path + "/id");
        }
        else if (!seenIds.Add(id))
        {
            AddHealthError(issues, PolicyErrorCode.DuplicateId, path + "/id");
        }

        var owner = ParseProbeEnum<PrefixOwner>(target.Owner, path + "/owner", issues);
        var protocol = ParseProbeEnum<ProbeProtocol>(target.Protocol, path + "/protocol", issues);
        var context = ParseProbeEnum<ExecutionContextKind>(target.Context, path + "/context", issues);
        var expect = ParseProbeEnum<ProbeExpectation>(target.Expect, path + "/expect", issues);

        var host = target.Host ?? "";
        if (target.Host is null)
        {
            AddHealthError(issues, PolicyErrorCode.MissingField, path + "/host");
        }
        else if (!IsValidProbeHost(host))
        {
            AddHealthError(issues, PolicyErrorCode.ProbeHostInvalid, path + "/host");
        }

        if (target.Port is null)
        {
            AddHealthError(issues, PolicyErrorCode.MissingField, path + "/port");
        }
        else if (target.Port is < 1 or > 65535)
        {
            AddHealthError(issues, PolicyErrorCode.ProbePortInvalid, path + "/port");
        }

        // An unknown protocol is already reported; its path and proxy rules cannot be judged.
        var probePath = target.Path ?? "";
        if (protocol is { } known && (known == ProbeProtocol.Https ? !IsValidProbePath(probePath) : probePath.Length > 0))
        {
            AddHealthError(issues, PolicyErrorCode.ProbePathInvalid, path + "/path");
        }

        var viaProxy = target.ViaProxy ?? false;
        if (viaProxy && (protocol is not (null or ProbeProtocol.Https) || browser?.ApprovedProxyEndpoint is null))
        {
            AddHealthError(issues, PolicyErrorCode.ProbeProxyNotConfigured, path + "/viaProxy");
        }

        return new ProbeTarget(id, owner ?? default, protocol ?? default, host, target.Port ?? 0, probePath, context ?? default,
            expect ?? default, viaProxy);
    }

    private static T? ParseProbeEnum<T>(string? value, string path, List<PolicyIssue> issues) where T : struct, Enum
    {
        if (PolicyRules.TryParseEnum<T>(value, out var result))
        {
            return result;
        }

        AddHealthError(issues, value is null ? PolicyErrorCode.MissingField : PolicyErrorCode.UnknownValue, path);
        return null;
    }

    // IDN-free hostname (dot-separated labels of [A-Za-z0-9-], 1..63 chars) or a canonical dotted-quad IPv4 literal.
    // No scheme, slash, '@', ':' or space can pass the label check, which also keeps IPv6 literals out.
    private static bool IsValidProbeHost(string host)
    {
        if (host.Length > MaxHostnameLength
            || !host.Split('.').All(label => label.Length is >= 1 and <= MaxHostLabelLength
                && label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-')))
        {
            return false;
        }

        // Anything the resolver reads as an IP address must be spelled canonically: shorthand ("10.0.0"), octal ("0177.0.0.1"), hex
        // ("0x7f000001") and out-of-range forms would otherwise pass as a hostname yet connect to another address. A host made only of
        // digits and dots that does not parse is a broken literal, not a name.
        return IPAddress.TryParse(host, out var address)
            ? address.ToString() == host
            : !host.All(c => char.IsAsciiDigit(c) || c == '.');
    }

    // Absolute path with no query, fragment, dot-dot segment, whitespace or control character.
    private static bool IsValidProbePath(string path)
        => path.StartsWith('/')
            && !path.Contains("..", StringComparison.Ordinal)
            && !path.Any(c => c is '?' or '#' || char.IsWhiteSpace(c) || char.IsControl(c));

    private static void AddHealthError(List<PolicyIssue> issues, PolicyErrorCode code, string path)
        => issues.Add(new PolicyIssue(code, IssueSeverity.Error, path));
}
