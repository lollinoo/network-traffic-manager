using Microsoft.Win32;
using Ntm.Core.Browser;
using Ntm.Windows.Browser;

namespace Ntm.Windows.IntegrationTests.Browser;

public class EdgeLiveReadTests
{
    private const string TestRoot = @"SOFTWARE\NtmEdgeLiveReadTests";

    [Fact]
    [Trait("Category", "Integration")]
    public void Read_LiveMachineHive_ReturnsMachineReportAndDoesNotThrow()
    {
        var report = new EdgePolicyReader().Read(PolicyHive.Machine);

        Assert.Equal(PolicyHive.Machine, report.Hive);
        Assert.NotNull(report.Findings);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Read_LiveUserHive_ReturnsUserReportAndDoesNotThrow()
    {
        var report = new EdgePolicyReader().Read(PolicyHive.User);

        Assert.Equal(PolicyHive.User, report.Hive);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Read_UndefinedHive_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new EdgePolicyReader().Read((PolicyHive)99));
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Read_MissingKey_ReportsKeyNotPresent()
    {
        var subKey = $@"{TestRoot}\{Guid.NewGuid():N}";

        var report = new EdgePolicyReader(subKey).Read(PolicyHive.User);

        Assert.False(report.KeyPresent);
        Assert.False(report.ProxySettingsPresent);
        Assert.Contains("EDGE_PROXY_NOT_CONFIGURED", report.Findings);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Read_TestCreatedUserKey_ReadsValuesWithTheirKinds()
    {
        var subKey = $@"{TestRoot}\{Guid.NewGuid():N}";
        try
        {
            using (var key = Registry.CurrentUser.CreateSubKey(subKey))
            {
                key.SetValue("ProxySettings", """{"ProxyMode":"fixed_servers","ProxyServer":"p.example:8080"}""", RegistryValueKind.String);
                key.SetValue("ProxyServer", "legacy:1", RegistryValueKind.String);
                key.SetValue("QuicAllowed", 0, RegistryValueKind.DWord);
                key.SetValue("DnsOverHttpsMode", 1, RegistryValueKind.DWord);
            }

            var report = new EdgePolicyReader(subKey).Read(PolicyHive.User);

            Assert.Equal(PolicyHive.User, report.Hive);
            Assert.True(report.KeyPresent);
            Assert.Equal("fixed_servers", report.ProxyMode);
            Assert.Equal("p.example:8080", report.ProxyServer);
            Assert.False(report.QuicAllowed);
            Assert.Null(report.DnsOverHttpsMode);
            Assert.Contains("EDGE_PROXY_POLICY_CONFLICT", report.Findings);
            Assert.Contains("EDGE_VALUE_TYPE_MISMATCH:DnsOverHttpsMode", report.Findings);
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(TestRoot, throwOnMissingSubKey: false);
        }
    }
}
