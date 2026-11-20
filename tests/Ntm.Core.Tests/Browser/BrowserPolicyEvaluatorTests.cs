using Ntm.Core.Browser;
using Ntm.Core.Policy;

namespace Ntm.Core.Tests.Browser;

public class BrowserPolicyEvaluatorTests
{
    private static readonly BrowserPolicy Expected = new(true, true, new ProxyEndpoint("proxy.corp.example", 8080));

    private static EdgePolicyReport Report(bool proxySettingsPresent = true, string? proxyServer = "proxy.corp.example:8080",
        bool legacy = false, string? proxyMode = "fixed_servers") =>
        new(PolicyHive.Machine, true, proxySettingsPresent, proxyMode, proxyServer, legacy, null, null, null, []);

    [Fact]
    public void Evaluate_ProxyNotExpected_IsNotExpected()
    {
        // Even a missing or conflicting report is irrelevant when the policy does not expect a proxy.
        var policy = new BrowserPolicy(true, false, null);

        Assert.Equal(BrowserCheck.NotExpected, BrowserPolicyEvaluator.Evaluate(Report(false, null, true), policy));
    }

    [Fact]
    public void Evaluate_ProxySettingsMissing_IsProxyNotConfigured()
    {
        Assert.Equal(BrowserCheck.ProxyNotConfigured, BrowserPolicyEvaluator.Evaluate(Report(proxySettingsPresent: false, proxyServer: null), Expected));
    }

    [Fact]
    public void Evaluate_SettingsPlusLegacyValues_IsLegacyPolicyConflict()
    {
        Assert.Equal(BrowserCheck.LegacyPolicyConflict, BrowserPolicyEvaluator.Evaluate(Report(legacy: true), Expected));
    }

    [Fact]
    public void Evaluate_LegacyConflictAndWrongHost_ConflictWins()
    {
        Assert.Equal(BrowserCheck.LegacyPolicyConflict, BrowserPolicyEvaluator.Evaluate(Report(proxyServer: "rogue.example:8080", legacy: true), Expected));
    }

    [Theory]
    [InlineData("rogue.example:8080")]
    [InlineData("proxy.corp.example:3128")]
    [InlineData("proxy.corp.example")]
    [InlineData("")]
    [InlineData(null)]
    public void Evaluate_ProxyServerDiffersFromHostPort_IsProxyMismatch(string? proxyServer)
    {
        Assert.Equal(BrowserCheck.ProxyMismatch, BrowserPolicyEvaluator.Evaluate(Report(proxyServer: proxyServer), Expected));
    }

    [Theory]
    [InlineData("direct")]
    [InlineData("pac_script")]
    [InlineData("auto_detect")]
    [InlineData("system")]
    [InlineData("FIXED_SERVERS")]
    [InlineData("")]
    [InlineData(null)]
    public void Evaluate_NotFixedServersModeWithMatchingLeftoverServer_IsProxyMismatch(string? proxyMode)
    {
        // Edge applies ProxyServer only in the exact fixed_servers mode; in any other mode a leftover value is ignored.
        Assert.Equal(BrowserCheck.ProxyMismatch, BrowserPolicyEvaluator.Evaluate(Report(proxyMode: proxyMode), Expected));
    }

    [Fact]
    public void Evaluate_ProxyExpectedWithoutApprovedEndpoint_IsProxyMismatch()
    {
        var policy = new BrowserPolicy(true, true, null);

        Assert.Equal(BrowserCheck.ProxyMismatch, BrowserPolicyEvaluator.Evaluate(Report(), policy));
    }

    [Theory]
    [InlineData("proxy.corp.example:8080")]
    [InlineData("PROXY.Corp.Example:8080")]
    public void Evaluate_ProxyServerMatchesHostPort_IsOkIgnoringHostCase(string proxyServer)
    {
        Assert.Equal(BrowserCheck.Ok, BrowserPolicyEvaluator.Evaluate(Report(proxyServer: proxyServer), Expected));
    }
}
