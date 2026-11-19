using System.Reflection;

namespace Ntm.Windows.IntegrationTests;

public class AssemblySmokeTests
{
    [Fact]
    public void Product_assembly_loads()
    {
        Assert.Equal("Ntm.Windows", Assembly.Load("Ntm.Windows").GetName().Name);
    }
}
