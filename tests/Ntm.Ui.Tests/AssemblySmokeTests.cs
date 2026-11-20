using System.Reflection;

namespace Ntm.Ui.Tests;

public class AssemblySmokeTests
{
    [Fact]
    public void Product_assembly_loads()
    {
        Assert.Equal("NetworkTrafficManager.UI", Assembly.Load("NetworkTrafficManager.UI").GetName().Name);
    }
}
