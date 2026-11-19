using System.Text.Json;
using Ntm.Core.Policy;
using Ntm.Core.Ports;

namespace Ntm.Service.State;

// Persisted anti-rollback watermark (FR-06, T22): state\service-state.json holds only the last accepted policy revision.
// Read() never deletes or repairs the file; a damaged file yields null + IsCorrupt so the orchestrator raises 1401 STATE_CORRUPT.
internal sealed class ServiceStateFile(string path) : IAcceptedRevisionStore
{
    private const int SchemaVersion = 1;

    private volatile bool isCorrupt;

    // Outcome of the most recent Read(): true when the file exists but is unreadable, malformed, tampered or of another schema.
    public bool IsCorrupt => isCorrupt;

    public AcceptedRevision? Read()
    {
        byte[] bytes;
        try
        {
            bytes = File.ReadAllBytes(path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            isCorrupt = false;
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Corrupt();
        }

        try
        {
            var document = JsonSerializer.Deserialize(bytes, ServiceStateJsonContext.Default.ServiceStateDocument);
            if (document is { SchemaVersion: SchemaVersion, Accepted: { Revision: >= 1 } accepted }
                && !string.IsNullOrWhiteSpace(accepted.PolicyId)
                && !string.IsNullOrWhiteSpace(accepted.ContentSha256))
            {
                isCorrupt = false;
                return new AcceptedRevision(accepted.PolicyId, accepted.Revision, accepted.ContentSha256, accepted.AcceptedUtc);
            }
        }
        catch (JsonException)
        {
            // falls through to Corrupt()
        }

        return Corrupt();
    }

    // Temp file in the target directory, flushed to disk, then swapped in so a crash leaves the old file or the new one, never a mix.
    // The directory is created and secured by the service start-up (DataDirectoryGuard), not here.
    public void Write(AcceptedRevision revision)
    {
        var document = new ServiceStateDocument(
            SchemaVersion,
            new AcceptedRevisionDocument(revision.PolicyId, revision.Revision, revision.ContentSha256, revision.AcceptedUtc));
        var bytes = JsonSerializer.SerializeToUtf8Bytes(document, ServiceStateJsonContext.Default.ServiceStateDocument);
        var temp = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }

            if (File.Exists(path))
            {
                File.Replace(temp, path, destinationBackupFileName: null);
            }
            else
            {
                File.Move(temp, path);
            }
        }
        catch
        {
            TryDelete(temp);
            throw;
        }
    }

    private AcceptedRevision? Corrupt()
    {
        isCorrupt = true;
        return null;
    }

    private static void TryDelete(string file)
    {
        try
        {
            File.Delete(file);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // best effort: the stray temp file is ignored by Read()
        }
    }
}
