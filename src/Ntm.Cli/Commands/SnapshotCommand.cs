using Ntm.Core.Inventory;
using Ntm.Core.Ports;
using Ntm.Core.Serialization;

namespace Ntm.Cli.Commands;

// ntm snapshot [--out <file>]: captures the network state in the User context (FR-01) and prints it, or writes it to a file.
internal sealed class SnapshotCommand(INetworkInventory inventory, TextWriter stdout, TextWriter stderr)
{
    public const string IncompleteCode = "SNAPSHOT_INCOMPLETE";
    public const string CaptureFailedCode = "SNAPSHOT_CAPTURE_FAILED";
    public const string WriteFailedCode = "SNAPSHOT_WRITE_FAILED";

    // The vendor service name is the SPEC default; the CLI has no policy to take it from.
    private static readonly CaptureOptions Options = new(ExecutionContextKind.User, ["PulseSecureService"], true);

    public async Task<int> RunAsync(string? outPath, CancellationToken ct)
    {
        NetworkSnapshot snapshot;
        try
        {
            snapshot = await inventory.CaptureAsync(Options, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return CliOutput.WriteError(stderr, CaptureFailedCode, $"The network inventory could not be captured: {ex.GetType().Name}.", ExitCodes.Internal);
        }

        if (outPath is null)
        {
            CliOutput.WriteSnapshot(stdout, snapshot);
        }
        else
        {
            var failure = await TryWriteAsync(outPath, snapshot, ct).ConfigureAwait(false);
            if (failure is not null)
            {
                return CliOutput.WriteError(stderr, WriteFailedCode, failure, ExitCodes.InputError);
            }
        }

        return snapshot.Complete
            ? ExitCodes.Ok
            : CliOutput.WriteError(stderr, IncompleteCode, $"The snapshot is incomplete: {string.Join("; ", snapshot.CaptureErrors)}.", ExitCodes.Negative);
    }

    // Writes next to the target and moves it over, so a reader never sees a half-written file. Returns an error message, or null on success.
    private async Task<string?> TryWriteAsync(string outPath, NetworkSnapshot snapshot, CancellationToken ct)
    {
        string? temp = null;
        try
        {
            var fullPath = Path.GetFullPath(outPath);
            temp = Path.Combine(Path.GetDirectoryName(fullPath) ?? ".", $".{Path.GetFileName(fullPath)}.{Guid.NewGuid():N}.tmp");
            await File.WriteAllTextAsync(temp, CoreJson.SerializeSnapshot(snapshot), CliOutput.Utf8NoBom, ct).ConfigureAwait(false);
            File.Move(temp, fullPath, overwrite: true);
            temp = null;
            CliOutput.WriteJson(stdout, new SnapshotWritten(snapshot.Complete, fullPath, snapshot.Interfaces.Count, snapshot.Routes.Count), CliJsonContext.Default.SnapshotWritten);
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return $"The snapshot could not be written to '{outPath}': {ex.GetType().Name}.";
        }
        finally
        {
            DeleteQuietly(temp);
        }
    }

    private static void DeleteQuietly(string? path)
    {
        if (path is null)
        {
            return;
        }

        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // best effort: the temp file sits next to the target and is harmless
        }
    }
}
