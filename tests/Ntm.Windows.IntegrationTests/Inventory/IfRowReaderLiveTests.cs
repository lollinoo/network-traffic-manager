using Ntm.Windows.Inventory;

namespace Ntm.Windows.IntegrationTests.Inventory;

// Read-only GetIfTable2 checks against THIS machine. Agreement with GetAdaptersAddresses on LUID, index, GUID, type and alias
// proves the hand-written MIB_IF_ROW2 offsets at run time, on top of the static layout tests.
[Trait("Category", "Integration")]
public class IfRowReaderLiveTests
{
    [Fact]
    public void Read_Live_SucceedsWithUniqueNonZeroLuids()
    {
        var result = IfRowReader.Read();

        Assert.Equal(0, result.Status);
        Assert.NotEmpty(result.Rows);
        Assert.All(result.Rows, r => Assert.NotEqual(0UL, r.Luid));
        Assert.Equal(result.Rows.Count, result.Rows.Select(r => r.Luid).Distinct().Count());
    }

    [Fact]
    public void Read_Live_EveryAdapterHasAnAgreeingRow()
    {
        var rows = IfRowReader.Read().Rows.ToDictionary(r => r.Luid);
        var adapters = AdapterReader.Read().Adapters;

        Assert.NotEmpty(adapters);
        Assert.All(adapters, a =>
        {
            Assert.True(rows.TryGetValue(a.Luid, out var row), $"No MIB_IF_ROW2 for LUID {a.Luid} ({a.FriendlyName}).");
            Assert.Equal(a.IfIndex, row.IfIndex);
            Assert.Equal(a.Id, row.Id);
            Assert.Equal(a.IfType, row.IfType);
            Assert.Equal(a.FriendlyName, row.Alias);
        });
    }

    [Fact]
    public void Read_Live_FilterRowsAreNotBoundToIp()
    {
        // A filter module sits below the adapter it filters; TCP/IP binds to that adapter, never to the filter.
        var filters = IfRowReader.Read().Rows.Where(r => r.FilterInterface).Select(r => r.Luid).ToHashSet();

        Assert.All(AdapterReader.Read().Adapters.Where(a => filters.Contains(a.Luid)), a =>
        {
            Assert.False(a.Ipv4Enabled, $"{a.FriendlyName} is flagged as a filter but has IPv4.");
            Assert.False(a.Ipv6Enabled, $"{a.FriendlyName} is flagged as a filter but has IPv6.");
        });
    }
}
