namespace Ntm.Windows.IntegrationTests.TestSupport;

internal sealed class TempDirectory : IDisposable
{
    public TempDirectory()
    {
        FullPath = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "ntm-it-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(FullPath);
    }

    public string FullPath { get; }

    public string Combine(params string[] relativeParts)
    {
        ArgumentNullException.ThrowIfNull(relativeParts);
        return System.IO.Path.Combine([FullPath, .. relativeParts]);
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(FullPath, recursive: true);
        }
        catch (IOException)
        {
            // best effort: a leftover folder under %TEMP% is harmless
        }
        catch (UnauthorizedAccessException)
        {
            // best effort: a leftover folder under %TEMP% is harmless
        }
    }
}
