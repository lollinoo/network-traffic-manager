using System.Net;
using Microsoft.Win32;
using Ntm.Core.Browser;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Windows.Browser;
using Ntm.Windows.Dns;
using Ntm.Windows.Policy;

namespace Ntm.Windows.IntegrationTests.Qa;

// QA edge cases for the registry parsers (FR-12, SPEC 8.1, 9.3): every parser is driven with in-memory values only;
// the two live tests only read the registry.
public class RegistryParsersEdgeTests
{
    private const string AdminKeyPath = @"SOFTWARE\Policies\CompanyX\NetworkTrafficManager";

    private static RegValue Sz(string value) => new(RegistryValueKind.String, value);

    private static RegValue Dword(int value) => new(RegistryValueKind.DWord, value);

    private static EdgePolicyReport ParseEdge(params (string Name, RegValue Value)[] values) =>
        EdgePolicyParser.Parse(PolicyHive.Machine, values.ToDictionary(v => v.Name, v => v.Value));

    // ---------------------------------------------------------------- EdgePolicyParser

    [Theory]
    [InlineData("{\"ProxyMode\":\"direct\",}")]
    [InlineData("/* c */ {\"ProxyMode\":\"direct\"}")]
    [InlineData("{\"ProxyMode\":\"direct\"} trailing")]
    [InlineData("{\"ProxyMode\":'direct'}")]
    [InlineData("   ")]
    [InlineData("{\"ProxyMode\"")]
    [InlineData("\0")]
    public void Parse_MalformedProxySettingsJson_ReportsUnparseableWithoutValues(string json)
    {
        var report = ParseEdge(("ProxySettings", Sz(json)));

        Assert.True(report.ProxySettingsPresent);
        Assert.Contains("EDGE_PROXY_SETTINGS_UNPARSEABLE", report.Findings);
        Assert.Null(report.ProxyMode);
        Assert.Null(report.ProxyServer);
    }

    [Fact]
    public void Parse_ProxySettingsNestedBeyondDefaultDepth_ReportsUnparseableAndDoesNotThrow()
    {
        var json = "{\"a\":" + new string('[', 200) + new string(']', 200) + ",\"ProxyMode\":\"direct\"}";

        var report = ParseEdge(("ProxySettings", Sz(json)));

        Assert.Contains("EDGE_PROXY_SETTINGS_UNPARSEABLE", report.Findings);
        Assert.Null(report.ProxyMode);
    }

    [Theory]
    [InlineData("{\"ProxyMode\":true,\"ProxyServer\":false}")]
    [InlineData("{\"ProxyMode\":[\"direct\"],\"ProxyServer\":{\"a\":1}}")]
    [InlineData("{\"ProxyMode\":1.5e300,\"ProxyServer\":-0}")]
    public void Parse_ProxySettingsWithWrongTypedMembers_KeepsPresentAndIgnoresMembers(string json)
    {
        var report = ParseEdge(("ProxySettings", Sz(json)));

        Assert.True(report.ProxySettingsPresent);
        Assert.Null(report.ProxyMode);
        Assert.Null(report.ProxyServer);
        Assert.Empty(report.Findings);
    }

    [Fact]
    public void Parse_EmptyJsonObject_IsPresentWithoutModeOrFindings()
    {
        var report = ParseEdge(("ProxySettings", Sz("{}")));

        Assert.True(report.ProxySettingsPresent);
        Assert.Null(report.ProxyMode);
        Assert.Null(report.ProxyServer);
        Assert.Empty(report.Findings);
    }

    [Theory]
    [InlineData("banana")]
    [InlineData("")]
    [InlineData("FIXED_SERVERS")]
    [InlineData("fixed_servers ")]
    public void Parse_UnknownProxyMode_IsPassedThroughVerbatimWithoutFinding(string mode)
    {
        var report = ParseEdge(("ProxySettings", Sz("{\"ProxyMode\":\"" + mode + "\"}")));

        Assert.Equal(mode, report.ProxyMode);
        Assert.Empty(report.Findings);
    }

    [Fact]
    public void Parse_JsonMemberNamesAreCaseSensitive_LowercaseMembersAreIgnored()
    {
        var report = ParseEdge(("ProxySettings", Sz("{\"proxymode\":\"direct\",\"PROXYSERVER\":\"p:1\"}")));

        Assert.True(report.ProxySettingsPresent);
        Assert.Null(report.ProxyMode);
        Assert.Null(report.ProxyServer);
    }

    [Fact]
    public void Parse_HugeProxyServerValue_IsKeptWithoutTruncationOrThrow()
    {
        var host = new string('a', 2_000_000);

        var report = ParseEdge(("ProxySettings", Sz("{\"ProxyMode\":\"fixed_servers\",\"ProxyServer\":\"" + host + ":8080\"}")));

        Assert.Equal(host + ":8080", report.ProxyServer);
        Assert.Empty(report.Findings);
    }

    [Fact]
    public void Parse_HugeJsonWithManyMembers_DoesNotThrow()
    {
        var members = string.Join(',', Enumerable.Range(0, 50_000).Select(i => $"\"k{i}\":{i}"));

        var report = ParseEdge(("ProxySettings", Sz("{" + members + ",\"ProxyMode\":\"direct\"}")));

        Assert.Equal("direct", report.ProxyMode);
        Assert.Empty(report.Findings);
    }

    [Fact]
    public void Parse_HugeLegacyValue_StillCountsAsLegacyOnly()
    {
        var report = ParseEdge(("ProxyBypassList", Sz(new string('x', 3_000_000))));

        Assert.True(report.LegacyProxyValuesPresent);
        Assert.Equal(["EDGE_LEGACY_PROXY_ONLY"], report.Findings);
    }

    [Fact]
    public void Parse_LegacyProxyModeAndProxySettings_ProxySettingsWinsAndLegacyModeIsNotSurfaced()
    {
        var report = ParseEdge(
            ("ProxySettings", Sz("{\"ProxyMode\":\"fixed_servers\",\"ProxyServer\":\"new:1\"}")),
            ("ProxyMode", Sz("direct")));

        Assert.Equal("fixed_servers", report.ProxyMode);
        Assert.Equal("new:1", report.ProxyServer);
        Assert.Contains("EDGE_PROXY_POLICY_CONFLICT", report.Findings);
    }

    [Fact]
    public void Parse_ProxySettingsWithoutModeAndLegacyProxyMode_DoesNotFallBackToLegacyMode()
    {
        var report = ParseEdge(("ProxySettings", Sz("{}")), ("ProxyMode", Sz("fixed_servers")), ("ProxyServer", Sz("old:3128")));

        Assert.Null(report.ProxyMode);
        Assert.Null(report.ProxyServer);
        Assert.Contains("EDGE_PROXY_POLICY_CONFLICT", report.Findings);
    }

    [Fact]
    public void Parse_PacScriptSettingsWithDirectFallbackUrl_DoesNotLeakPacUrlIntoProxyServer()
    {
        const string json = "{\"ProxyMode\":\"pac_script\",\"ProxyPacUrl\":\"http://wpad.corp.example/proxy.pac\",\"ProxyBypassList\":\"DIRECT\"}";

        var report = ParseEdge(("ProxySettings", Sz(json)));

        Assert.Equal("pac_script", report.ProxyMode);
        Assert.Null(report.ProxyServer);
        Assert.Empty(report.Findings);
    }

    [Fact]
    public void Parse_LegacyPacUrlWithDirectBypassOnly_ReportsLegacyOnlyAndNoMode()
    {
        var report = ParseEdge(("ProxyPacUrl", Sz("http://wpad.corp.example/proxy.pac")), ("ProxyBypassList", Sz("DIRECT")));

        Assert.True(report.LegacyProxyValuesPresent);
        Assert.False(report.ProxySettingsPresent);
        Assert.Null(report.ProxyMode);
        Assert.Null(report.ProxyServer);
        Assert.Equal(["EDGE_LEGACY_PROXY_ONLY"], report.Findings);
    }

    [Fact]
    public void Parse_AllLegacyValuesWithWrongKind_ReportOneMismatchEachAndLegacyOnly()
    {
        var report = ParseEdge(
            ("ProxyMode", Dword(1)),
            ("ProxyServer", Dword(2)),
            ("ProxyPacUrl", Dword(3)),
            ("ProxyBypassList", Dword(4)));

        Assert.True(report.LegacyProxyValuesPresent);
        foreach (var name in new[] { "ProxyMode", "ProxyServer", "ProxyPacUrl", "ProxyBypassList" })
        {
            Assert.Single(report.Findings, "EDGE_VALUE_TYPE_MISMATCH:" + name);
        }

        Assert.Contains("EDGE_LEGACY_PROXY_ONLY", report.Findings);
    }

    [Theory]
    [InlineData(RegistryValueKind.ExpandString)]
    [InlineData(RegistryValueKind.MultiString)]
    [InlineData(RegistryValueKind.Binary)]
    [InlineData(RegistryValueKind.QWord)]
    [InlineData(RegistryValueKind.None)]
    [InlineData(RegistryValueKind.Unknown)]
    public void Parse_ProxySettingsWithNonStringKind_ReportsMismatchAndIgnoresPayload(RegistryValueKind kind)
    {
        var report = ParseEdge(("ProxySettings", new RegValue(kind, "{\"ProxyMode\":\"direct\"}")));

        Assert.False(report.ProxySettingsPresent);
        Assert.Null(report.ProxyMode);
        Assert.Contains("EDGE_VALUE_TYPE_MISMATCH:ProxySettings", report.Findings);
    }

    [Theory]
    [InlineData(RegistryValueKind.String)]
    [InlineData(RegistryValueKind.DWord)]
    public void Parse_KindAndPayloadDisagree_IsTreatedAsMismatch(RegistryValueKind kind)
    {
        object? payload = kind == RegistryValueKind.String ? 5 : "5";

        var report = ParseEdge(("ProxySettings", new RegValue(kind, payload)), ("QuicAllowed", new RegValue(kind, payload)));

        Assert.False(report.ProxySettingsPresent);
        Assert.Null(report.QuicAllowed);
        Assert.Contains("EDGE_VALUE_TYPE_MISMATCH:ProxySettings", report.Findings);
        Assert.Contains("EDGE_VALUE_TYPE_MISMATCH:QuicAllowed", report.Findings);
    }

    [Theory]
    [InlineData(RegistryValueKind.String)]
    [InlineData(RegistryValueKind.DWord)]
    public void Parse_NullPayload_IsTreatedAsMismatchAndDoesNotThrow(RegistryValueKind kind)
    {
        var report = ParseEdge(
            ("ProxySettings", new RegValue(kind, null)),
            ("QuicAllowed", new RegValue(kind, null)),
            ("DnsOverHttpsMode", new RegValue(kind, null)));

        Assert.False(report.ProxySettingsPresent);
        Assert.Null(report.QuicAllowed);
        Assert.Null(report.DnsOverHttpsMode);
        Assert.Contains("EDGE_VALUE_TYPE_MISMATCH:DnsOverHttpsMode", report.Findings);
    }

    [Theory]
    [InlineData(int.MinValue, true)]
    [InlineData(int.MaxValue, true)]
    [InlineData(-1, true)]
    [InlineData(0, false)]
    public void Parse_QuicAllowedBoundaryDwords_MapNonZeroToTrue(int raw, bool expected)
    {
        Assert.Equal(expected, ParseEdge(("QuicAllowed", Dword(raw))).QuicAllowed);
    }

    [Fact]
    public void Parse_QuicAllowedQWord_IsMismatch()
    {
        var report = ParseEdge(("QuicAllowed", new RegValue(RegistryValueKind.QWord, 1L)));

        Assert.Null(report.QuicAllowed);
        Assert.Contains("EDGE_VALUE_TYPE_MISMATCH:QuicAllowed", report.Findings);
    }

    [Fact]
    public void Parse_WebRtcLocalhostWrongKindAndWebRtcIpHandlingValid_FallsBackAndReportsMismatch()
    {
        var report = ParseEdge(("WebRtcLocalhostIpHandling", Dword(1)), ("WebRtcIPHandling", Sz("disable_non_proxied_udp")));

        Assert.Equal("disable_non_proxied_udp", report.WebRtcIpHandlingPolicy);
        Assert.Contains("EDGE_VALUE_TYPE_MISMATCH:WebRtcLocalhostIpHandling", report.Findings);
    }

    [Fact]
    public void Parse_BothWebRtcValuesPresent_LocalhostPolicyWins()
    {
        var report = ParseEdge(("WebRtcLocalhostIpHandling", Sz("default_public_interface_only")), ("WebRtcIPHandling", Sz("default")));

        Assert.Equal("default_public_interface_only", report.WebRtcIpHandlingPolicy);
    }

    [Fact]
    public void Parse_EmptyDictionary_ReportsNotConfiguredForRequestedHive()
    {
        var report = EdgePolicyParser.Parse(PolicyHive.User, new Dictionary<string, RegValue>());

        Assert.Equal(PolicyHive.User, report.Hive);
        Assert.True(report.KeyPresent);
        Assert.Equal(["EDGE_PROXY_NOT_CONFIGURED"], report.Findings);
    }

    [Fact]
    public void Parse_Findings_NeverEchoValueContent()
    {
        var report = ParseEdge(
            ("ProxySettings", Sz("{\"ProxyServer\":\"secret-host.corp.example:3128\",")),
            ("ProxyServer", Dword(5)),
            ("DnsOverHttpsMode", new RegValue(RegistryValueKind.Binary, new byte[] { 1, 2 })));

        Assert.DoesNotContain(report.Findings, f => f.Contains("secret-host", StringComparison.OrdinalIgnoreCase));
        Assert.All(report.Findings, f => Assert.Matches("^EDGE_[A-Z_]+(:[A-Za-z]+)?$", f));
    }

    [Fact]
    public void Parse_SameInputTwice_ProducesIdenticalFindingsInSameOrder()
    {
        (string, RegValue)[] input = [("ProxySettings", Sz("{")), ("ProxyMode", Dword(1)), ("QuicAllowed", Sz("1"))];

        Assert.Equal(ParseEdge(input).Findings, ParseEdge(input).Findings);
    }

    // ---------------------------------------------------------------- NrptRuleParser

    [Fact]
    public void Parse_EmptyMultiSzName_ReturnsNoRuleAndFlagsUnparsed()
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.GroupPolicy, Array.Empty<string>(), "10.1.2.3");

        Assert.Null(rule);
        Assert.True(unparsed);
    }

    [Fact]
    public void Parse_MultiSzNameOfOnlyBlanksAndNulls_ReturnsNoRule()
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.Local, new string?[] { null, "", "\t", " " }, null);

        Assert.Null(rule);
        Assert.True(unparsed);
    }

    [Fact]
    public void Parse_MultiSzNameWithNullEntry_SkipsItWithoutFlag()
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.Local, new string?[] { ".a.example", null, ".b.example" }, null);

        Assert.False(unparsed);
        Assert.Equal([".a.example", ".b.example"], rule!.Namespaces);
    }

    [Theory]
    [MemberData(nameof(WrongTypedNames))]
    public void Parse_NameWithUnsupportedRegType_ReturnsNoRuleAndFlagsUnparsed(object name)
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.GroupPolicy, name, "10.1.2.3");

        Assert.Null(rule);
        Assert.True(unparsed);
    }

    public static TheoryData<object> WrongTypedNames() =>
    [
        5L,
        true,
        new object[] { ".corp.example" },
        new List<string> { ".corp.example" },
        new int[] { 1 },
        DBNull.Value,
        1.5,
    ];

    [Fact]
    public void Parse_NamespaceWithPaddingWhitespace_IsTrimmed()
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.Local, "  .corp.example\t", null);

        Assert.False(unparsed);
        Assert.Equal([".corp.example"], rule!.Namespaces);
    }

    [Fact]
    public void Parse_DuplicateAndRootNamespaces_ArePreservedInOrder()
    {
        var (rule, _) = NrptRuleParser.Parse(NrptSource.Local, new[] { ".", ".a.example", ".a.example" }, null);

        Assert.Equal([".", ".a.example", ".a.example"], rule!.Namespaces);
    }

    [Fact]
    public void Parse_UnicodeNamespace_IsKeptVerbatim()
    {
        var (rule, _) = NrptRuleParser.Parse(NrptSource.Local, ".bücher.example", null);

        Assert.Equal([".bücher.example"], rule!.Namespaces);
    }

    [Fact]
    public void Parse_EmptyMultiSzServers_ReturnsRuleWithoutServersAndNoFlag()
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.GroupPolicy, ".corp.example", Array.Empty<string>());

        Assert.False(unparsed);
        Assert.Empty(rule!.Servers);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData(";")]
    [InlineData(";;; ;\t;")]
    public void Parse_BlankOrSeparatorOnlyServersString_ReturnsNoServersAndNoFlag(string servers)
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.GroupPolicy, ".corp.example", servers);

        Assert.False(unparsed);
        Assert.Empty(rule!.Servers);
    }

    [Fact]
    public void Parse_MultiSzServersOfBlankEntries_ReturnsNoServersAndNoFlag()
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.GroupPolicy, ".corp.example", new[] { "", "  ", ";" });

        Assert.False(unparsed);
        Assert.Empty(rule!.Servers);
    }

    [Theory]
    [InlineData("garbage")]
    [InlineData("10.0.0.1:53")]
    [InlineData("10.0.0.1,10.0.0.2")]
    [InlineData("10.0.0.1/24")]
    [InlineData("dns.corp.example")]
    [InlineData("1.2.3.4.5")]
    [InlineData("1..2.3")]
    [InlineData("::g")]
    [InlineData("fd00::1::2")]
    [InlineData("١.٢.٣.٤")]
    [InlineData("999.999.999.999")]
    [InlineData("-1.0.0.1")]
    public void Parse_GarbageServerToken_FlagsUnparsedAndYieldsNoServer(string token)
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.GroupPolicy, ".corp.example", token);

        Assert.True(unparsed);
        Assert.NotNull(rule);
        Assert.Empty(rule.Servers);
    }

    [Fact]
    public void Parse_GarbageBetweenGoodServersInMultiSz_KeepsGoodOnesInOrder()
    {
        var (rule, unparsed) = NrptRuleParser.Parse(
            NrptSource.Local,
            ".corp.example",
            new[] { "10.0.0.1", "garbage;fd00::2", "300.1.1.1", "10.0.0.3" });

        Assert.True(unparsed);
        Assert.Equal([IPAddress.Parse("10.0.0.1"), IPAddress.Parse("fd00::2"), IPAddress.Parse("10.0.0.3")], rule!.Servers);
    }

    [Fact]
    public void Parse_NullEntryInMultiSzServers_DoesNotThrow()
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.Local, ".corp.example", new string?[] { "10.0.0.1", null });

        Assert.False(unparsed);
        Assert.Equal([IPAddress.Parse("10.0.0.1")], rule!.Servers);
    }

    [Theory]
    [MemberData(nameof(WrongTypedServers))]
    public void Parse_ServersWithUnsupportedRegType_FlagsUnparsedAndKeepsRule(object servers)
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.GroupPolicy, ".corp.example", servers);

        Assert.True(unparsed);
        Assert.Equal([".corp.example"], rule!.Namespaces);
        Assert.Empty(rule.Servers);
    }

    public static TheoryData<object> WrongTypedServers() =>
    [
        5L,
        new byte[] { 10, 0, 0, 1 },
        true,
        new object[] { "10.0.0.1" },
        new List<string> { "10.0.0.1" },
        DBNull.Value,
    ];

    [Theory]
    [InlineData("10.0.0.1\t10.0.0.2", 2)]
    [InlineData("10.0.0.1 10.0.0.2", 2)]
    [InlineData("10.0.0.1;;10.0.0.2;", 2)]
    [InlineData("  10.0.0.1  ;  fd00::2  ", 2)]
    [InlineData("::ffff:10.0.0.1", 1)]
    public void Parse_ServerSeparatorsAndPadding_AreTolerated(string servers, int expectedCount)
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.GroupPolicy, ".corp.example", servers);

        Assert.False(unparsed);
        Assert.Equal(expectedCount, rule!.Servers.Count);
    }

    [Fact]
    public void Parse_Ipv6LoopbackAndCompressedForms_AreAccepted()
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.Local, ".corp.example", "::1;fd00:0:0:0:0:0:0:53");

        Assert.False(unparsed);
        Assert.Equal([IPAddress.IPv6Loopback, IPAddress.Parse("fd00::53")], rule!.Servers);
    }

    [Fact]
    public void Parse_HugeServerList_ParsesEveryAddress()
    {
        var servers = string.Join(';', Enumerable.Range(0, 50_000).Select(i => $"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}"));

        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.GroupPolicy, ".corp.example", servers);

        Assert.False(unparsed);
        Assert.Equal(50_000, rule!.Servers.Count);
    }

    [Fact]
    public void Parse_HugeGarbageServerToken_FlagsUnparsedWithoutThrowing()
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.GroupPolicy, ".corp.example", new string('9', 5_000_000));

        Assert.True(unparsed);
        Assert.Empty(rule!.Servers);
    }

    [Theory]
    [InlineData(NrptSource.GroupPolicy)]
    [InlineData(NrptSource.Local)]
    public void Parse_Source_IsCarriedThroughUnchanged(NrptSource source)
    {
        var (rule, _) = NrptRuleParser.Parse(source, ".corp.example", null);

        Assert.Equal(source, rule!.Source);
    }

    // ---------------------------------------------------------------- AdminRegistrySettingsReader (in-memory Parse)

    [Fact]
    public void Parse_KillSwitchDwordTwo_IsOn()
    {
        Assert.True(AdminRegistrySettingsReader.Parse(2, null).KillSwitch);
    }

    [Theory]
    [MemberData(nameof(NonDwordZeroKillSwitchValues))]
    public void Parse_KillSwitchOfAnyNonDwordZeroType_FailsClosedToOn(object killSwitch)
    {
        Assert.True(AdminRegistrySettingsReader.Parse(killSwitch, null).KillSwitch);
    }

    public static TheoryData<object> NonDwordZeroKillSwitchValues() =>
    [
        "1",
        "true",
        "",
        "  ",
        "0\0",
        0u,
        (short)0,
        (byte)0,
        false,
        true,
        0.0,
        new string[] { "0" },
        Array.Empty<string>(),
        Array.Empty<byte>(),
        DBNull.Value,
        int.MinValue,
        int.MaxValue,
    ];

    [Fact]
    public void Parse_KillSwitchAbsent_IsOff()
    {
        Assert.False(AdminRegistrySettingsReader.Parse(null, "ApprovedRoutes").KillSwitch);
    }

    [Theory]
    [InlineData("approvedroutes")]
    [InlineData("APPROVEDROUTES")]
    [InlineData("approvedRoutes")]
    [InlineData("ApprovedRoutes ")]
    [InlineData("\tApprovedRoutes")]
    [InlineData("ApprovedRoutes\0")]
    [InlineData("ApprovedRoutes\r\n")]
    [InlineData("ApprovedRoutеs")]
    [InlineData("ApprovedRoutes;DiagnosticsOnly")]
    [InlineData("Approved_Routes")]
    [InlineData("Enabled")]
    [InlineData("true")]
    [InlineData("2")]
    [InlineData("1")]
    public void Parse_MaxModeNotExactlyApprovedRoutes_FailsClosedToDiagnosticsOnly(string maxMode)
    {
        Assert.Equal(PolicyMode.DiagnosticsOnly, AdminRegistrySettingsReader.Parse(null, maxMode).MaxMode);
    }

    [Theory]
    [MemberData(nameof(NonStringMaxModeValues))]
    public void Parse_MaxModeOfNonStringType_FailsClosedToDiagnosticsOnly(object maxMode)
    {
        Assert.Equal(PolicyMode.DiagnosticsOnly, AdminRegistrySettingsReader.Parse(null, maxMode).MaxMode);
    }

    public static TheoryData<object> NonStringMaxModeValues() =>
    [
        (int)PolicyMode.ApprovedRoutes,
        long.MaxValue,
        PolicyMode.ApprovedRoutes,
        new string[] { "ApprovedRoutes" },
        new byte[] { 65 },
        true,
        DBNull.Value,
    ];

    [Fact]
    public void Parse_KillSwitchAndMaxMode_AreIndependent()
    {
        var killedWithGarbageMode = AdminRegistrySettingsReader.Parse(1, "approvedroutes");
        var openWithApprovedRoutes = AdminRegistrySettingsReader.Parse(0, "ApprovedRoutes");

        Assert.Equal(new AdminOverrides(true, PolicyMode.DiagnosticsOnly), killedWithGarbageMode);
        Assert.Equal(new AdminOverrides(false, PolicyMode.ApprovedRoutes), openWithApprovedRoutes);
    }

    [Fact]
    public void Parse_HugeStrings_DoNotThrowAndFailClosed()
    {
        var huge = new string('A', 5_000_000);

        var result = AdminRegistrySettingsReader.Parse(huge, huge);

        Assert.Equal(new AdminOverrides(true, PolicyMode.DiagnosticsOnly), result);
    }

    [Fact]
    public void Default_IsNoKillSwitchAndDiagnosticsOnly()
    {
        Assert.Equal(new AdminOverrides(false, PolicyMode.DiagnosticsOnly), AdminOverrides.Default);
        Assert.Equal(AdminOverrides.Default, AdminRegistrySettingsReader.Parse(null, null));
    }

    // ---------------------------------------------------------------- live reads (strictly read-only)

    [Fact]
    [Trait("Category", "Integration")]
    public void Read_LiveAdminKeyTwice_IsStableAndDoesNotCreateTheKey()
    {
        var existedBefore = AdminKeyExists();

        var first = new AdminRegistrySettingsReader().Read();
        var second = new AdminRegistrySettingsReader().Read();

        Assert.Equal(first, second);
        Assert.Equal(existedBefore, AdminKeyExists());
        if (!existedBefore)
        {
            Assert.Equal(AdminOverrides.Default, first);
        }
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Read_LiveAdminKey_AgreesWithParseOfTheRawValues()
    {
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = hklm.OpenSubKey(AdminKeyPath, writable: false);
        var expected = key is null
            ? AdminOverrides.Default
            : AdminRegistrySettingsReader.Parse(key.GetValue("KillSwitch"), key.GetValue("MaxMode"));

        Assert.Equal(expected, new AdminRegistrySettingsReader().Read());
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Read_LiveNrptAndEdge_AreStableBetweenTwoReadsAndNeverThrow()
    {
        var firstErrors = new List<string>();
        var secondErrors = new List<string>();

        var nrptFirst = new NrptRegistryReader().Read(firstErrors);
        var nrptSecond = new NrptRegistryReader().Read(secondErrors);
        var edgeFirst = new EdgePolicyReader().Read(PolicyHive.Machine);
        var edgeSecond = new EdgePolicyReader().Read(PolicyHive.Machine);

        Assert.Equal(nrptFirst is null, nrptSecond is null);
        Assert.Equal(firstErrors.Count, secondErrors.Count);
        Assert.Equal(edgeFirst.Findings, edgeSecond.Findings);
        Assert.Equal(edgeFirst.KeyPresent, edgeSecond.KeyPresent);
    }

    private static bool AdminKeyExists()
    {
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = hklm.OpenSubKey(AdminKeyPath, writable: false);
        return key is not null;
    }
}
