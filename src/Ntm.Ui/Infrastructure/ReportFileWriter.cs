using System.IO;
using System.Text;

namespace Ntm.Ui.Infrastructure;

public static class ReportFileWriter
{
    // UTF-8 without BOM, written to path + ".tmp" and moved over the target so a reader never sees a partial report.
    public static async Task WriteAsync(string path, string content, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(content);

        var tmp = path + ".tmp";
        try
        {
            await File.WriteAllTextAsync(tmp, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), ct).ConfigureAwait(false);
            File.Move(tmp, path, overwrite: true);
        }
        catch
        {
            TryDelete(tmp);
            throw;
        }
    }

    private static void TryDelete(string tmp)
    {
        try
        {
            File.Delete(tmp);
        }
        catch (IOException)
        {
            // best effort: the original failure is the one that matters
        }
        catch (UnauthorizedAccessException)
        {
            // best effort: the original failure is the one that matters
        }
    }
}
