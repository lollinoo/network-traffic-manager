using Ntm.Windows.Dns;

namespace Ntm.Windows.IntegrationTests.Dns;

[Trait("Category", "Integration")]
public class NrptLiveReadTests
{
    [Fact]
    public void Read_LiveMachine_DoesNotThrowAndReturnsWellFormedRules()
    {
        var errors = new List<string>();

        var rules = new NrptRegistryReader().Read(errors);

        Assert.All(errors, e => Assert.Equal("NRPT_UNAVAILABLE", e));
        if (rules is null)
        {
            Assert.NotEmpty(errors);
            return;
        }

        Assert.All(rules, r =>
        {
            Assert.NotEmpty(r.Namespaces);
            Assert.NotNull(r.Servers);
        });
    }
}
