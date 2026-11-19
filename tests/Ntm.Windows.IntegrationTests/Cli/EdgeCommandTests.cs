using System.Text.Json;
using Ntm.Cli.Commands;
using Ntm.Core.Browser;
using Ntm.Core.Ports;
using Ntm.Windows.Browser;

namespace Ntm.Windows.IntegrationTests.Cli;

public sealed class EdgeCommandTests
{
    private static EdgePolicyReport Report(PolicyHive hive, params string[] findings) =>
        new(hive, KeyPresent: true, ProxySettingsPresent: true, ProxyMode: "fixed_servers", ProxyServer: "proxy.example.test:3128",
            LegacyProxyValuesPresent: false, QuicAllowed: false, DnsOverHttpsMode: "off", WebRtcIpHandlingPolicy: null, Findings: findings);

    [Fact]
    public void Run_BothHives_PrintsMachineAndUserReportsWithFindingsAndExitsZero()
    {
        var reader = new FakeReader(
            hive => hive == PolicyHive.Machine
                ? Report(hive, "EDGE_PROXY_POLICY_CONFLICT")
                : Report(hive, "EDGE_LEGACY_PROXY_ONLY", "EDGE_VALUE_TYPE_MISMATCH:QuicAllowed"));
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exit = new EdgeCommand(reader, stdout, stderr).Run();

        Assert.Equal(0, exit);
        Assert.Equal("", stderr.ToString());
        Assert.Equal([PolicyHive.Machine, PolicyHive.User], reader.Calls);
        using var json = JsonDocument.Parse(stdout.ToString());
        var machine = json.RootElement.GetProperty("machine");
        var user = json.RootElement.GetProperty("user");
        Assert.Equal("Machine", machine.GetProperty("hive").GetString());
        Assert.Equal("User", user.GetProperty("hive").GetString());
        Assert.Equal("proxy.example.test:3128", machine.GetProperty("proxyServer").GetString());
        Assert.Equal("EDGE_PROXY_POLICY_CONFLICT", Assert.Single(machine.GetProperty("findings").EnumerateArray()).GetString());
        Assert.Equal(
            ["EDGE_LEGACY_PROXY_ONLY", "EDGE_VALUE_TYPE_MISMATCH:QuicAllowed"],
            user.GetProperty("findings").EnumerateArray().Select(f => f.GetString()).ToArray());
    }

    [Fact]
    public void Run_KeysAbsent_StillExitsZero()
    {
        var reader = new FakeReader(hive => Report(hive, "EDGE_PROXY_NOT_CONFIGURED") with { KeyPresent = false });
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exit = new EdgeCommand(reader, stdout, stderr).Run();

        Assert.Equal(0, exit);
        using var json = JsonDocument.Parse(stdout.ToString());
        Assert.False(json.RootElement.GetProperty("machine").GetProperty("keyPresent").GetBoolean());
        Assert.False(json.RootElement.GetProperty("user").GetProperty("keyPresent").GetBoolean());
    }

    [Fact]
    public void Run_ReaderThrows_ExitsFourWithErrorEnvelopeAndEmptyStdout()
    {
        var reader = new FakeReader(_ => throw new InvalidOperationException("boom"));
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exit = new EdgeCommand(reader, stdout, stderr).Run();

        Assert.Equal(4, exit);
        Assert.Equal("", stdout.ToString());
        using var json = JsonDocument.Parse(stderr.ToString());
        Assert.False(json.RootElement.GetProperty("ok").GetBoolean());
        Assert.Equal("EDGE_READ_FAILED", json.RootElement.GetProperty("code").GetString());
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Run_LiveReader_ExitsZeroAndPrintsBothHives()
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exit = new EdgeCommand(new EdgePolicyReader(), stdout, stderr).Run();

        Assert.Equal(0, exit);
        Assert.Equal("", stderr.ToString());
        using var json = JsonDocument.Parse(stdout.ToString());
        Assert.Equal("Machine", json.RootElement.GetProperty("machine").GetProperty("hive").GetString());
        Assert.Equal("User", json.RootElement.GetProperty("user").GetProperty("hive").GetString());
    }

    private sealed class FakeReader(Func<PolicyHive, EdgePolicyReport> read) : IEdgePolicyReader
    {
        public List<PolicyHive> Calls { get; } = [];

        public EdgePolicyReport Read(PolicyHive hive)
        {
            Calls.Add(hive);
            return read(hive);
        }
    }
}
