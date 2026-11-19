using System.Globalization;
using Ntm.Core.Policy;

namespace Ntm.Core.Browser;

public static class BrowserPolicyEvaluator
{
    public static BrowserCheck Evaluate(EdgePolicyReport report, BrowserPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(policy);

        if (!policy.ProxyExpected)
        {
            return BrowserCheck.NotExpected;
        }

        if (!report.ProxySettingsPresent)
        {
            return BrowserCheck.ProxyNotConfigured;
        }

        // ProxySettings overrides the legacy Proxy* values, so having both is ambiguous.
        if (report.LegacyProxyValuesPresent)
        {
            return BrowserCheck.LegacyPolicyConflict;
        }

        // Edge applies ProxyServer only in the exact fixed_servers mode (direct, PAC and the rest ignore a leftover value).
        // An absent approved endpoint cannot match any configured server. The port is digits, so a full
        // case-insensitive comparison is the same as a case-insensitive host comparison.
        return string.Equals(report.ProxyMode, "fixed_servers", StringComparison.Ordinal)
            && policy.ApprovedProxyEndpoint is { } proxy
            && string.Equals(report.ProxyServer, string.Create(CultureInfo.InvariantCulture, $"{proxy.Host}:{proxy.Port}"), StringComparison.OrdinalIgnoreCase)
            ? BrowserCheck.Ok
            : BrowserCheck.ProxyMismatch;
    }
}
