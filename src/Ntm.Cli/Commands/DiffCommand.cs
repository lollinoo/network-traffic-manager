using System.Text.Json;
using Ntm.Core.Inventory;
using Ntm.Core.Serialization;

namespace Ntm.Cli.Commands;

// ntm diff <a.json> <b.json>: compares two saved snapshots (FR-03). Exit 0 iff there is no change.
internal sealed class DiffCommand(TextWriter stdout, TextWriter stderr)
{
    public const long MaxFileBytes = 32L * 1024 * 1024;
    public const string UnreadableCode = "SNAPSHOT_UNREADABLE";
    public const string TooLargeCode = "SNAPSHOT_TOO_LARGE";
    public const string UnparseableCode = "SNAPSHOT_UNPARSEABLE";

    public async Task<int> RunAsync(string beforePath, string afterPath, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(beforePath);
        ArgumentNullException.ThrowIfNull(afterPath);

        var before = await LoadAsync(beforePath, ct).ConfigureAwait(false);
        if (before.ExitCode is { } beforeFailure)
        {
            return beforeFailure;
        }

        var after = await LoadAsync(afterPath, ct).ConfigureAwait(false);
        if (after.ExitCode is { } afterFailure)
        {
            return afterFailure;
        }

        var diff = SnapshotDiffer.Compare(before.Snapshot!, after.Snapshot!);
        CliOutput.WriteDiff(stdout, diff);
        return diff.Changes.Count == 0 ? ExitCodes.Ok : ExitCodes.Negative;
    }

    // Either the snapshot or the exit code of the failure (already reported on stderr).
    private async Task<(NetworkSnapshot? Snapshot, int? ExitCode)> LoadAsync(string path, CancellationToken ct)
    {
        byte[] bytes;
        try
        {
            if (new FileInfo(path).Length > MaxFileBytes)
            {
                return (null, CliOutput.WriteError(stderr, TooLargeCode, $"'{path}' is larger than {MaxFileBytes / (1024 * 1024)} MiB.", ExitCodes.InputError));
            }

            bytes = await File.ReadAllBytesAsync(path, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return (null, CliOutput.WriteError(stderr, UnreadableCode, $"'{path}' could not be read: {ex.GetType().Name}.", ExitCodes.InputError));
        }

        try
        {
            return (CoreJson.DeserializeSnapshot(bytes), null);
        }
        catch (JsonException ex)
        {
            return (null, CliOutput.WriteError(stderr, UnparseableCode, $"'{path}' is not a valid snapshot: {ex.Message}", ExitCodes.InputError));
        }
    }
}
