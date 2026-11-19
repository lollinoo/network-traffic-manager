namespace Ntm.Windows.IntegrationTests.TestSupport;

internal static class RepoRoot
{
    private const string SolutionFileName = "NetworkTrafficManager.sln";

    private static readonly Lazy<string> RootPath = new(Locate);

    public static string Path => RootPath.Value;

    public static string Combine(params string[] relativeParts)
    {
        ArgumentNullException.ThrowIfNull(relativeParts);
        return System.IO.Path.Combine([Path, .. relativeParts]);
    }

    private static string Locate()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(System.IO.Path.Combine(dir.FullName, SolutionFileName)))
            {
                return dir.FullName;
            }
        }

        throw new InvalidOperationException(
            $"{SolutionFileName} not found above '{AppContext.BaseDirectory}'.");
    }
}
