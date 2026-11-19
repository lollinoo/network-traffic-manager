using System.Reflection;
using System.Xml.Linq;
using Ntm.Ui.Ipc;
using Ntm.Ui.Shell;

namespace Ntm.Ui.Tests;

// M5 / SPEC 16: the UI depends only on the IPC contracts, runs as the invoking user and reaches no admin operation.
public class ProjectBoundaryTests
{
    private static string CsprojPath => Path.Combine(UiRepoRoot.UiDir, "Ntm.Ui.csproj");

    private static Assembly UiAssembly => typeof(INtmServiceClient).Assembly;

    [Fact]
    public void Csproj_ProjectReferences_AreOnlyNtmContracts()
    {
        var references = XDocument.Load(CsprojPath).Descendants("ProjectReference")
            .Select(e => Path.GetFileNameWithoutExtension((string?)e.Attribute("Include") ?? string.Empty))
            .ToList();

        Assert.Equal(["Ntm.Contracts"], references);
    }

    [Fact]
    public void UiAssembly_References_NoCoreWindowsOrServiceAssembly()
    {
        var referenced = UiAssembly.GetReferencedAssemblies().Select(a => a.Name).ToList();

        Assert.Contains("Ntm.Contracts", referenced);
        Assert.DoesNotContain("Ntm.Core", referenced);
        Assert.DoesNotContain("Ntm.Windows", referenced);
        Assert.DoesNotContain("NetworkTrafficManager.Service", referenced);
    }

    [Fact]
    public void Manifest_RequestsAsInvokerWithoutUiAccess()
    {
        var manifest = File.ReadAllText(Path.Combine(UiRepoRoot.UiDir, "app.manifest"));

        Assert.Contains("level=\"asInvoker\"", manifest, StringComparison.Ordinal);
        Assert.Contains("uiAccess=\"false\"", manifest, StringComparison.Ordinal);
        Assert.Contains("PerMonitorV2", manifest, StringComparison.Ordinal);
        Assert.DoesNotContain("requireAdministrator", manifest, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Csproj_DoesNotSetSelfContainedOrInvariantGlobalization()
    {
        var csproj = File.ReadAllText(CsprojPath);

        Assert.DoesNotContain("SelfContained", csproj, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("InvariantGlobalization", csproj, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Sources_OutsideIpc_NeverMentionReloadPolicy()
    {
        var ipcDir = Path.Combine(UiRepoRoot.UiDir, "Ipc") + Path.DirectorySeparatorChar;

        var offenders = new[] { "*.cs", "*.xaml", "*.resx" }
            .SelectMany(UiRepoRoot.UiFiles)
            .Where(f => !f.StartsWith(ipcDir, StringComparison.OrdinalIgnoreCase))
            .Where(f => File.ReadAllText(f).Contains("ReloadPolicy", StringComparison.OrdinalIgnoreCase))
            .Select(f => Path.GetRelativePath(UiRepoRoot.Root, f))
            .ToList();

        Assert.Empty(offenders);
    }

    [Fact]
    public void ServiceClientInterface_ExposesNoReloadOperation()
    {
        var members = typeof(INtmServiceClient).GetMembers().Select(m => m.Name);

        Assert.DoesNotContain(members, n => n.Contains("Reload", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Types_OutsideIpcNamespace_HaveNoReloadPolicyMembers()
    {
        const BindingFlags All = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance
            | BindingFlags.Static | BindingFlags.DeclaredOnly;

        var offenders = UiAssembly.GetTypes()
            .Where(t => t.Namespace != "Ntm.Ui.Ipc")
            .Where(t => t.Name.Contains("ReloadPolicy", StringComparison.OrdinalIgnoreCase)
                     || t.GetMembers(All).Any(m => m.Name.Contains("ReloadPolicy", StringComparison.OrdinalIgnoreCase)))
            .Select(t => t.FullName)
            .ToList();

        Assert.Empty(offenders);
    }
}

// Per-session single instance (FR-13); unique names keep the test away from a running UI.
public class SingleInstanceGuardTests
{
    private static SingleInstanceGuard NewGuard(string id) =>
        new($@"Local\NtmUiTest.{id}", $@"Local\NtmUiTest.{id}.Activate");

    [Fact]
    public void TryAcquire_SecondInstance_Fails()
    {
        var id = Guid.NewGuid().ToString("N");
        using var first = NewGuard(id);
        using var second = NewGuard(id);

        Assert.True(first.TryAcquire());
        // the mutex is thread-affine and recursive: probe from another thread
        var secondResult = true;
        var probe = new Thread(() => secondResult = second.TryAcquire());
        probe.Start();
        probe.Join();

        Assert.False(secondResult);
    }

    [Fact]
    public void SignalExisting_FromSecondInstance_RaisesActivationRequested()
    {
        var id = Guid.NewGuid().ToString("N");
        using var first = NewGuard(id);
        using var second = NewGuard(id);
        using var raised = new ManualResetEventSlim();
        first.ActivationRequested += (_, _) => raised.Set();
        Assert.True(first.TryAcquire());

        second.SignalExisting();

        Assert.True(raised.Wait(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));
    }
}
