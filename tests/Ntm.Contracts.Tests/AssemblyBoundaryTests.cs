using System.Reflection;

namespace Ntm.Contracts.Tests;

public class AssemblyBoundaryTests
{
    [Fact]
    public void Contracts_reference_no_other_product_assembly()
    {
        var refs = Assembly.Load("Ntm.Contracts").GetReferencedAssemblies().Select(a => a.Name!);

        Assert.DoesNotContain(refs, n => n.StartsWith("Ntm.", StringComparison.Ordinal));
    }
}
