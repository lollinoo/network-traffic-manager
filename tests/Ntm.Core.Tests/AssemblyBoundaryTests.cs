using System.Reflection;

namespace Ntm.Core.Tests;

public class AssemblyBoundaryTests
{
    [Fact]
    public void Core_references_only_the_base_class_library()
    {
        var refs = Assembly.Load("Ntm.Core").GetReferencedAssemblies().Select(a => a.Name!);

        Assert.DoesNotContain(refs, n => n.StartsWith("Ntm.", StringComparison.Ordinal)
            || n.StartsWith("Presentation", StringComparison.Ordinal)
            || n.StartsWith("Microsoft.Win32", StringComparison.Ordinal));
    }

    // SPEC §16: Core is portable, so every assembly it references must be part of the shared framework (no NuGet package).
    [Fact]
    public void Core_references_no_assembly_outside_the_shared_framework()
    {
        var frameworkDir = Path.GetDirectoryName(typeof(object).Assembly.Location)!;

        var outside = Assembly.Load("Ntm.Core").GetReferencedAssemblies()
            .Select(a => a.Name!)
            .Where(n => !string.Equals(
                Path.GetDirectoryName(Assembly.Load(n).Location), frameworkDir, StringComparison.OrdinalIgnoreCase))
            .ToList();

        Assert.Empty(outside);
    }
}
