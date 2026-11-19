using System.Security.AccessControl;
using System.Text;
using Ntm.Core.Execution;
using Ntm.Core.Ports;

namespace Ntm.Windows.Journal;

// Durable append-only JSONL intent journal (FR-08, T10, T22). Lines are Core JournalCodec records.
// verifyDirectory returns null when the journal directory is secure, otherwise a violation text; the optional
// verifyFile does the same for the open journal file's own security descriptor (an inherited ACE can make the file
// writable although the directory looks safe). Never creates directories and never deletes the file; the only bytes
// it ever removes are a torn, unterminated tail (an append that never returned).
public sealed class JsonlRouteJournal(string path, Func<string, string?> verifyDirectory, Func<FileSystemSecurity, string?>? verifyFile = null)
    : IRouteJournal
{
    internal const int MaxLineBytes = 16 * 1024;

    // New adds (BatchStarted, AddIntent) stop at MaxFileBytes. Everything else, above all the records that remove or
    // roll back owned routes, may use the extra headroom so the kill switch still works on a full journal.
    internal const long MaxFileBytes = 8L * 1024 * 1024;
    internal const long RollbackHeadroomBytes = 1024 * 1024;

    // Strict: invalid bytes are an error, never a silent U+FFFD substitution.
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private readonly Lock _gate = new();
    private readonly string _directory = Path.GetDirectoryName(Path.GetFullPath(path))
        ?? throw new ArgumentException("The journal path has no directory.", nameof(path));

    // Blocking file IO runs on the thread pool so a slow flush never stalls the caller's thread.
    public Task AppendAsync(JournalRecord record, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(record);
        return Task.Run(() => Append(record, ct), ct);
    }

    public Task<JournalReadResult> ReadAllAsync(CancellationToken ct) => Task.Run(() => ReadAll(ct), ct);

    private void Append(JournalRecord record, CancellationToken ct)
    {
        var bytes = Utf8.GetBytes(JournalCodec.Encode(record) + "\n");
        if (bytes.Length - 1 > MaxLineBytes)
        {
            throw new IOException("JOURNAL_LINE_TOO_LARGE");
        }

        lock (_gate)
        {
            ct.ThrowIfCancellationRequested();
            var violation = verifyDirectory(_directory);
            if (violation is not null)
            {
                throw new IOException("JOURNAL_INSECURE: " + violation);
            }

            // FileShare.Read: while we hold the handle nobody else can write, so the service is the sole writer.
            using var stream = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read, 1, FileOptions.WriteThrough);
            violation = verifyFile?.Invoke(stream.GetAccessControl());
            if (violation is not null)
            {
                throw new IOException("JOURNAL_INSECURE: " + violation);
            }

            var cap = record.Kind is JournalRecordKind.BatchStarted or JournalRecordKind.AddIntent
                ? MaxFileBytes
                : MaxFileBytes + RollbackHeadroomBytes;
            if (stream.Length + bytes.Length > cap)
            {
                throw new IOException("JOURNAL_FULL");
            }

            DropTornTail(stream);
            stream.Seek(0, SeekOrigin.End);
            stream.Write(bytes);
            stream.Flush(flushToDisk: true);
        }
    }

    // ReadAll ignores an unterminated tail, so the executor numbers the next record as if it never existed. Cut it off
    // so the new record starts on its own line instead of being glued onto it (which would read back as CorruptLine).
    // A tail longer than any line we write is not our torn append: leave it alone and refuse.
    private static void DropTornTail(FileStream stream)
    {
        var length = stream.Length;
        if (length == 0)
        {
            return;
        }

        var window = new byte[(int)Math.Min(length, MaxLineBytes + 1)];
        stream.Seek(length - window.Length, SeekOrigin.Begin);
        stream.ReadExactly(window);
        if (window[^1] == (byte)'\n')
        {
            return;
        }

        var lastNewline = Array.LastIndexOf(window, (byte)'\n');
        if (lastNewline < 0 && length > window.Length)
        {
            throw new IOException("JOURNAL_CORRUPT_TAIL");
        }

        stream.SetLength(length - window.Length + lastNewline + 1);
    }

    private JournalReadResult ReadAll(CancellationToken ct)
    {
        lock (_gate)
        {
            ct.ThrowIfCancellationRequested();
            if (!Directory.Exists(_directory))
            {
                return new JournalReadResult([], JournalIssue.Unavailable);
            }

            if (verifyDirectory(_directory) is not null)
            {
                return new JournalReadResult([], JournalIssue.Insecure);
            }

            if (Directory.Exists(path))
            {
                return new JournalReadResult([], JournalIssue.Unavailable);
            }

            if (!File.Exists(path))
            {
                return new JournalReadResult([], JournalIssue.None);
            }

            byte[] data;
            try
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                if (verifyFile?.Invoke(stream.GetAccessControl()) is not null)
                {
                    return new JournalReadResult([], JournalIssue.Insecure);
                }

                if (stream.Length > MaxFileBytes + RollbackHeadroomBytes)
                {
                    return new JournalReadResult([], JournalIssue.Unavailable);
                }

                data = new byte[(int)stream.Length];
                stream.ReadExactly(data);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return new JournalReadResult([], JournalIssue.Unavailable);
            }

            return Parse(data);
        }
    }

    private static JournalReadResult Parse(byte[] data)
    {
        var records = new List<JournalRecord>();
        var start = 0;
        while (start < data.Length)
        {
            var end = Array.IndexOf(data, (byte)'\n', start);
            if (end < 0)
            {
                // Non-empty tail without a newline: a torn final write. Earlier records stay valid.
                return new JournalReadResult(records, JournalIssue.TornTail);
            }

            string line;
            try
            {
                line = Utf8.GetString(data, start, end - start);
            }
            catch (DecoderFallbackException)
            {
                return new JournalReadResult(records, JournalIssue.CorruptLine);
            }

            if (!JournalCodec.TryDecode(line, out var record))
            {
                return new JournalReadResult(records, JournalIssue.CorruptLine);
            }

            records.Add(record);
            start = end + 1;
        }

        return new JournalReadResult(records, JournalIssue.None);
    }
}
