using Microsoft.Win32;
using Ntm.Core.Browser;
using Ntm.Windows.Browser;

namespace Ntm.Windows.IntegrationTests.Browser;

public class EdgePolicyParserTests
{
    private const string FixedServers = """{"ProxyMode":"fixed_servers","ProxyServer":"proxy.corp.example:8080"}""";

    private static RegValue Sz(string value) => new(RegistryValueKind.String, value);

    private static RegValue Dword(int value) => new(RegistryValueKind.DWord, value);

    private static EdgePolicyReport Parse(PolicyHive hive, params (string Name, RegValue Value)[] values) =>
        EdgePolicyParser.Parse(hive, values.ToDictionary(v => v.Name, v => v.Value));

    [Fact]
    public void Parse_ProxySettingsAndLegacyProxyServer_ReportsConflict()
    {
        var report = Parse(PolicyHive.Machine, ("ProxySettings", Sz(FixedServers)), ("ProxyServer", Sz("other:3128")));

        Assert.True(report.ProxySettingsPresent);
        Assert.True(report.LegacyProxyValuesPresent);
        Assert.Contains("EDGE_PROXY_POLICY_CONFLICT", report.Findings);
        Assert.DoesNotContain("EDGE_LEGACY_PROXY_ONLY", report.Findings);
        Assert.DoesNotContain("EDGE_PROXY_NOT_CONFIGURED", report.Findings);
    }

    [Fact]
    public void Parse_ProxySettingsOnly_ReadsModeAndServerWithoutFindings()
    {
        var report = Parse(PolicyHive.Machine, ("ProxySettings", Sz(FixedServers)));

        Assert.Equal(PolicyHive.Machine, report.Hive);
        Assert.True(report.KeyPresent);
        Assert.True(report.ProxySettingsPresent);
        Assert.False(report.LegacyProxyValuesPresent);
        Assert.Equal("fixed_servers", report.ProxyMode);
        Assert.Equal("proxy.corp.example:8080", report.ProxyServer);
        Assert.Empty(report.Findings);
    }

    [Theory]
    [InlineData("ProxyMode")]
    [InlineData("ProxyServer")]
    [InlineData("ProxyPacUrl")]
    [InlineData("ProxyBypassList")]
    public void Parse_LegacyValueOnly_ReportsLegacyOnly(string name)
    {
        var report = Parse(PolicyHive.Machine, (name, Sz("x")));

        Assert.False(report.ProxySettingsPresent);
        Assert.True(report.LegacyProxyValuesPresent);
        Assert.Equal(["EDGE_LEGACY_PROXY_ONLY"], report.Findings);
        Assert.Null(report.ProxyMode);
        Assert.Null(report.ProxyServer);
    }

    [Fact]
    public void Parse_NoProxyValues_ReportsNotConfigured()
    {
        var report = Parse(PolicyHive.User, ("QuicAllowed", Dword(0)));

        Assert.Equal(PolicyHive.User, report.Hive);
        Assert.False(report.ProxySettingsPresent);
        Assert.False(report.LegacyProxyValuesPresent);
        Assert.Equal(["EDGE_PROXY_NOT_CONFIGURED"], report.Findings);
    }

    [Theory]
    [InlineData("{not json")]
    [InlineData("")]
    [InlineData("[1,2]")]
    [InlineData("\"text\"")]
    [InlineData("null")]
    [InlineData("\ud800")]
    public void Parse_UnparseableProxySettings_ReportsUnparseableAndDoesNotThrow(string json)
    {
        var report = Parse(PolicyHive.Machine, ("ProxySettings", Sz(json)));

        Assert.True(report.ProxySettingsPresent);
        Assert.Contains("EDGE_PROXY_SETTINGS_UNPARSEABLE", report.Findings);
        Assert.Null(report.ProxyMode);
        Assert.Null(report.ProxyServer);
    }

    [Fact]
    public void Parse_ProxySettingsWithNonStringMembers_IgnoresThemWithoutFinding()
    {
        var report = Parse(PolicyHive.Machine, ("ProxySettings", Sz("""{"ProxyMode":3,"ProxyServer":null}""")));

        Assert.True(report.ProxySettingsPresent);
        Assert.Null(report.ProxyMode);
        Assert.Null(report.ProxyServer);
        Assert.Empty(report.Findings);
    }

    [Fact]
    public void Parse_QuicAllowedStoredAsString_ReportsTypeMismatch()
    {
        var report = Parse(PolicyHive.Machine, ("QuicAllowed", Sz("0")));

        Assert.Null(report.QuicAllowed);
        Assert.Contains("EDGE_VALUE_TYPE_MISMATCH:QuicAllowed", report.Findings);
    }

    [Fact]
    public void Parse_ProxySettingsStoredAsDword_ReportsTypeMismatchAndNotPresent()
    {
        var report = Parse(PolicyHive.Machine, ("ProxySettings", Dword(1)));

        Assert.False(report.ProxySettingsPresent);
        Assert.Contains("EDGE_VALUE_TYPE_MISMATCH:ProxySettings", report.Findings);
        Assert.Contains("EDGE_PROXY_NOT_CONFIGURED", report.Findings);
    }

    [Fact]
    public void Parse_DnsOverHttpsModeStoredAsDword_ReportsTypeMismatch()
    {
        var report = Parse(PolicyHive.Machine, ("DnsOverHttpsMode", Dword(1)));

        Assert.Null(report.DnsOverHttpsMode);
        Assert.Contains("EDGE_VALUE_TYPE_MISMATCH:DnsOverHttpsMode", report.Findings);
    }

    [Fact]
    public void Parse_LegacyValueWithWrongKind_StillCountsAsPresentAndReportsMismatch()
    {
        var report = Parse(PolicyHive.Machine, ("ProxyServer", Dword(1)));

        Assert.True(report.LegacyProxyValuesPresent);
        Assert.Contains("EDGE_VALUE_TYPE_MISMATCH:ProxyServer", report.Findings);
        Assert.Contains("EDGE_LEGACY_PROXY_ONLY", report.Findings);
    }

    [Theory]
    [InlineData(0, false)]
    [InlineData(1, true)]
    [InlineData(7, true)]
    public void Parse_QuicAllowedDword_MapsNonZeroToTrue(int raw, bool expected)
    {
        var report = Parse(PolicyHive.Machine, ("QuicAllowed", Dword(raw)));

        Assert.Equal(expected, report.QuicAllowed);
        Assert.DoesNotContain(report.Findings, f => f.StartsWith("EDGE_VALUE_TYPE_MISMATCH", StringComparison.Ordinal));
    }

    [Fact]
    public void Parse_PrivacyValues_AreReported()
    {
        var report = Parse(
            PolicyHive.Machine,
            ("DnsOverHttpsMode", Sz("off")),
            ("WebRtcLocalhostIpHandling", Sz("default_public_interface_only")));

        Assert.Equal("off", report.DnsOverHttpsMode);
        Assert.Equal("default_public_interface_only", report.WebRtcIpHandlingPolicy);
        Assert.Null(report.QuicAllowed);
    }

    [Fact]
    public void Parse_WebRtcIpHandlingOnly_IsUsedAsFallback()
    {
        var report = Parse(PolicyHive.Machine, ("WebRtcIPHandling", Sz("disable_non_proxied_udp")));

        Assert.Equal("disable_non_proxied_udp", report.WebRtcIpHandlingPolicy);
    }

    [Fact]
    public void Parse_ValueNamesAreCaseInsensitive()
    {
        var report = Parse(PolicyHive.Machine, ("proxysettings", Sz(FixedServers)), ("QUICALLOWED", Dword(0)));

        Assert.True(report.ProxySettingsPresent);
        Assert.False(report.QuicAllowed);
    }

    [Fact]
    public void Parse_UnknownValues_AreIgnored()
    {
        var report = Parse(PolicyHive.Machine, ("HomepageLocation", Sz("https://example.test")));

        Assert.Equal(["EDGE_PROXY_NOT_CONFIGURED"], report.Findings);
    }

    [Fact]
    public void Parse_NullValues_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => EdgePolicyParser.Parse(PolicyHive.Machine, null!));
    }

    [Fact]
    public void Parse_ProxySettingsUnparseableAndLegacyPresent_ReportsBoth()
    {
        var report = Parse(PolicyHive.Machine, ("ProxySettings", Sz("{")), ("ProxyMode", Sz("direct")));

        Assert.Contains("EDGE_PROXY_SETTINGS_UNPARSEABLE", report.Findings);
        Assert.Contains("EDGE_PROXY_POLICY_CONFLICT", report.Findings);
    }
}
