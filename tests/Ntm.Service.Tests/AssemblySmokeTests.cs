using System.Reflection;

namespace Ntm.Service.Tests;

public class AssemblySmokeTests
{
    [Fact]
    public void Product_assembly_loads()
    {
        Assert.Equal("NetworkTrafficManager.Service", Assembly.Load("NetworkTrafficManager.Service").GetName().Name);
    }
}
