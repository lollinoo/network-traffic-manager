using Ntm.Core.Inventory;
using Ntm.Windows.Inventory;

namespace Ntm.Windows.IntegrationTests.Inventory;

// Read-only: queries the SCM and the Event Log of this machine, writes nothing.
[Trait("Category", "Integration")]
public class VendorReadersLiveTests
{
    [Fact]
    public void ServiceRead_EmptyNames_ReturnsEmptyList()
    {
        var result = VendorServiceReader.Read([]);

        Assert.NotNull(result);
        Assert.Empty(result);
    }

    [Fact]
    public void ServiceRead_UnknownServiceName_ReportsNotInstalled()
    {
        var name = "NtmDefinitelyMissing" + Guid.NewGuid().ToString("N");

        var result = VendorServiceReader.Read([name]);

        var status = Assert.Single(result!);
        Assert.Equal(name, status.Name);
        Assert.Equal(VendorServiceState.NotInstalled, status.State);
    }

    [Theory]
    [InlineData("")]
    [InlineData("bad/name")]
    [InlineData("bad\\name")]
    public void ServiceRead_InvalidServiceName_DoesNotThrowAndIsNotRunning(string name)
    {
        var result = VendorServiceReader.Read([name]);

        var status = Assert.Single(result!);
        Assert.Equal(name, status.Name);
        Assert.NotEqual(VendorServiceState.Running, status.State);
    }

    [Fact]
    public void ServiceRead_EventLogService_ReportsRunning()
    {
        var result = VendorServiceReader.Read(["EventLog"]);

        var status = Assert.Single(result!);
        Assert.Equal("EventLog", status.Name);
        Assert.Equal(VendorServiceState.Running, status.State);
    }

    [Fact]
    public void ServiceRead_MixedNames_KeepsInputOrder()
    {
        string[] names = ["PulseSecureService", "EventLog", "NtmDefinitelyMissing"];

        var result = VendorServiceReader.Read(names);

        Assert.Equal(names, result!.Select(s => s.Name));
        Assert.Equal(VendorServiceState.Running, result![1].State);
        Assert.Equal(VendorServiceState.NotInstalled, result[2].State);
    }

    [Fact]
    public void EventRead_ThisMachine_DoesNotThrowAndOnlyReturnsDocumentedIdsInWindow()
    {
        var now = DateTimeOffset.UtcNow;

        var result = VendorEventReader.Read(now);

        // null (channel absent or denied) is a valid outcome when Ivanti is not installed.
        if (result is null)
        {
            return;
        }

        Assert.All(result, e =>
        {
            Assert.True(e.Id is >= 100 and <= 110 or >= 300 and <= 308, $"unexpected id {e.Id}");
            Assert.True(e.Utc >= now - TimeSpan.FromHours(24));
        });
        Assert.Equal(result.OrderBy(e => e.Utc).Select(e => e.Utc), result.Select(e => e.Utc));
    }

    [Fact]
    public void EventRead_AbsentChannel_ReturnsNull()
    {
        var result = VendorEventReader.Read(DateTimeOffset.UtcNow, "NtmNoSuchChannel/" + Guid.NewGuid().ToString("N"));

        Assert.Null(result);
    }

    [Fact]
    public void EventRead_ApplicationChannelFarFutureNow_DoesNotThrow()
    {
        // A window in the far future matches nothing; proves the query path works on a real channel.
        var result = VendorEventReader.Read(DateTimeOffset.UtcNow.AddYears(50), "Application");

        Assert.NotNull(result);
        Assert.Empty(result);
    }
}
