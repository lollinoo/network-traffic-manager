using System.Net.NetworkInformation;
using Ntm.Windows.Identity;

namespace Ntm.Windows.IntegrationTests.Identity;

public class NlmCategoryReaderLiveTests
{
    [Fact]
    [Trait("Category", "Integration")]
    public void Read_LiveMachine_ReturnsNullOrMapOfKnownAdapters()
    {
        var map = NlmCategoryReader.Read();

        if (map is null)
        {
            return;
        }

        var adapterIds = NetworkInterface.GetAllNetworkInterfaces()
            .Select(n => Guid.TryParse(n.Id, out var id) ? id : Guid.Empty)
            .ToHashSet();
        Assert.All(map, kv =>
        {
            Assert.Contains(kv.Key, adapterIds);
            Assert.True(Enum.IsDefined(kv.Value));
        });
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Read_CalledTwice_IsConsistent()
    {
        var first = NlmCategoryReader.Read();
        var second = NlmCategoryReader.Read();

        Assert.Equal(first is null, second is null);
        if (first is not null && second is not null)
        {
            Assert.Equal(
                first.OrderBy(kv => kv.Key).ToArray(),
                second.OrderBy(kv => kv.Key).ToArray());
        }
    }
}
