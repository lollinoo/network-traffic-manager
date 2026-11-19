namespace Ntm.Windows.IntegrationTests;

public class NtmPathsTests
{
    private static readonly string CustomRoot = Path.Combine(Path.GetTempPath(), "ntm-paths-test");

    [Fact]
    public void Default_Root_IsCommonApplicationDataCompanyProduct()
    {
        var expected = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "CompanyX",
            "NetworkTrafficManager");

        Assert.Equal(expected, NtmPaths.Default.Root);
    }

    [Fact]
    public void Default_Root_EndsWithProgramDataLayoutFromSpec()
    {
        var suffix = Path.Combine("CompanyX", "NetworkTrafficManager");

        Assert.EndsWith(suffix, NtmPaths.Default.Root, StringComparison.Ordinal);
        Assert.True(Path.IsPathFullyQualified(NtmPaths.Default.Root));
    }

    [Fact]
    public void PolicyFile_CustomRoot_IsPolicyJsonUnderRoot()
    {
        Assert.Equal(Path.Combine(CustomRoot, "policy.json"), new NtmPaths(CustomRoot).PolicyFile);
    }

    [Fact]
    public void StateDirectory_CustomRoot_IsStateUnderRoot()
    {
        Assert.Equal(Path.Combine(CustomRoot, "state"), new NtmPaths(CustomRoot).StateDirectory);
    }

    [Fact]
    public void JournalFile_CustomRoot_IsJournalJsonlUnderState()
    {
        Assert.Equal(Path.Combine(CustomRoot, "state", "journal.jsonl"), new NtmPaths(CustomRoot).JournalFile);
    }

    [Fact]
    public void ServiceStateFile_CustomRoot_IsServiceStateJsonUnderState()
    {
        Assert.Equal(Path.Combine(CustomRoot, "state", "service-state.json"), new NtmPaths(CustomRoot).ServiceStateFile);
    }

    [Fact]
    public void LogsDirectory_CustomRoot_IsLogsUnderRoot()
    {
        Assert.Equal(Path.Combine(CustomRoot, "logs"), new NtmPaths(CustomRoot).LogsDirectory);
    }

    [Fact]
    public void DerivedPaths_DefaultRoot_AreAllUnderRoot()
    {
        var paths = NtmPaths.Default;

        foreach (var derived in new[] { paths.PolicyFile, paths.StateDirectory, paths.JournalFile, paths.ServiceStateFile, paths.LogsDirectory })
        {
            Assert.StartsWith(paths.Root + Path.DirectorySeparatorChar, derived, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Constants_Always_MatchSpecStrings()
    {
        Assert.Equal(@"SOFTWARE\Policies\CompanyX\NetworkTrafficManager", NtmPaths.AdminPolicyRegistryKey);
        Assert.Equal("NetworkTrafficManager", NtmPaths.ServiceName);
    }

    [Fact]
    public void Equality_SameRoot_IsValueBased()
    {
        Assert.Equal(new NtmPaths(CustomRoot), new NtmPaths(CustomRoot));
        Assert.NotEqual(new NtmPaths(CustomRoot), NtmPaths.Default);
    }
}
