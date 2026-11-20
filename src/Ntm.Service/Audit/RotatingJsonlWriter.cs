using System.Globalization;
using System.Text.RegularExpressions;

namespace Ntm.Service.Audit;

// Append-only JSONL file set: logs\ntm-yyyyMMdd[.NNN].jsonl. Rolls on the UTC day change and when a record would push the
// file past the size cap (.001, .002, ... .999, .1000, ...), deletes files older than the retention and, oldest first, files beyond the
// total quota. Every record is flushed. Append never throws: an IO failure drops the record and bumps DroppedCount.
internal sealed partial class RotatingJsonlWriter : IDisposable
{
    private const string Prefix = "ntm-";
    private const string Suffix = ".jsonl";

    private readonly Lock _gate = new();
    private readonly string _directory;
    private readonly TimeProvider _time;
    private long _maxFileBytes;
    private int _retentionDays;
    private long _quotaBytes;

    private FileStream? _stream;
    private DateOnly _day;
    private int _index;
    private long _otherBytes;
    private long _droppedCount;
    private bool _disposed;

    public RotatingJsonlWriter(string directory, TimeProvider time, long maxFileBytes, int retentionDays, long quotaBytes)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        ArgumentNullException.ThrowIfNull(time);
        _directory = directory;
        _time = time;
        Configure(maxFileBytes, retentionDays, quotaBytes);
    }

    // Records lost to IO or authorisation errors (internal health flag; never surfaced to the caller of Append).
    public long DroppedCount
    {
        get
        {
            lock (_gate)
            {
                return _droppedCount;
            }
        }
    }

    // Applies new limits (policy.logging may change at runtime); non-positive values are clamped to 1.
    public void Configure(long maxFileBytes, int retentionDays, long quotaBytes)
    {
        lock (_gate)
        {
            _maxFileBytes = Math.Max(1, maxFileBytes);
            _retentionDays = Math.Max(1, retentionDays);
            _quotaBytes = Math.Max(1, quotaBytes);
            if (_stream is not null)
            {
                TryPurge(Today());
            }
        }
    }

    public void Append(ReadOnlySpan<byte> line)
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            try
            {
                AppendCore(line);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _droppedCount++;
                CloseStream();
            }
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            CloseStream();
        }
    }

    private void AppendCore(ReadOnlySpan<byte> line)
    {
        long recordBytes = (long)line.Length + 1;
        long cap = Math.Min(_maxFileBytes, _quotaBytes);
        if (recordBytes > cap)
        {
            _droppedCount++;
            return;
        }

        DateOnly today = Today();
        if (_stream is null || today != _day)
        {
            Open(today);
        }

        // Also after Open: a resumed file may already be full (restart, day change, recovery after an IO error).
        if (_stream!.Length > 0 && _stream.Length + recordBytes > cap)
        {
            int next = _index + 1;
            CloseStream();
            OpenFile(today, next);
            Purge(today);
        }

        byte[] buffer = new byte[recordBytes];
        line.CopyTo(buffer);
        buffer[^1] = (byte)'\n';
        _stream.Write(buffer, 0, buffer.Length);
        _stream.Flush();

        if (_otherBytes + _stream.Length > _quotaBytes)
        {
            Purge(today);
        }
    }

    // Day change, first write or recovery after an IO error: resume the newest file of the day, then apply retention and quota.
    private void Open(DateOnly day)
    {
        CloseStream();
        Directory.CreateDirectory(_directory);
        int index = 0;
        foreach (LogFile file in ListFiles())
        {
            if (file.Day == day && file.Index > index)
            {
                index = file.Index;
            }
        }

        OpenFile(day, index);
        Purge(day);
    }

    private void OpenFile(DateOnly day, int index)
    {
        _stream = new FileStream(
            PathOf(day, index), FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete, bufferSize: 1);
        _day = day;
        _index = index;
    }

    private void Purge(DateOnly today)
    {
        List<LogFile> files = [.. ListFiles().OrderBy(f => f.Day).ThenBy(f => f.Index)];
        DateOnly oldestKept = today.AddDays(-_retentionDays);
        long total = 0;
        foreach (LogFile file in files)
        {
            if (!IsCurrent(file) && file.Day < oldestKept && TryDelete(file.Path))
            {
                continue;
            }

            file.Kept = true;
            total += file.Length;
        }

        foreach (LogFile file in files)
        {
            if (total <= _quotaBytes)
            {
                break;
            }

            if (file.Kept && !IsCurrent(file) && TryDelete(file.Path))
            {
                file.Kept = false;
                total -= file.Length;
            }
        }

        _otherBytes = files.Where(f => f.Kept && !IsCurrent(f)).Sum(f => f.Length);
    }

    // Limits changed while open: a failed purge must not lose records.
    private void TryPurge(DateOnly today)
    {
        try
        {
            Purge(today);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _droppedCount++;
        }
    }

    private static bool TryDelete(string path)
    {
        try
        {
            File.Delete(path);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private bool IsCurrent(LogFile file) => file.Day == _day && file.Index == _index;

    private IEnumerable<LogFile> ListFiles()
    {
        foreach (string path in Directory.EnumerateFiles(_directory, Prefix + "*" + Suffix))
        {
            Match m = NamePattern().Match(Path.GetFileName(path));
            if (!m.Success
                || !DateOnly.TryParseExact(m.Groups["day"].Value, "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out DateOnly day))
            {
                continue;
            }

            int index = m.Groups["idx"].Success ? int.Parse(m.Groups["idx"].Value, CultureInfo.InvariantCulture) : 0;
            long length;
            try
            {
                length = new FileInfo(path).Length;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                continue;
            }

            yield return new LogFile(path, day, index, length);
        }
    }

    private string PathOf(DateOnly day, int index) => Path.Combine(
        _directory,
        index == 0
            ? string.Create(CultureInfo.InvariantCulture, $"{Prefix}{day:yyyyMMdd}{Suffix}")
            : string.Create(CultureInfo.InvariantCulture, $"{Prefix}{day:yyyyMMdd}.{index:D3}{Suffix}"));

    private DateOnly Today() => DateOnly.FromDateTime(_time.GetUtcNow().UtcDateTime);

    private void CloseStream()
    {
        _stream?.Dispose();
        _stream = null;
    }

    // The index is zero-padded to three digits and grows past 999 ("{index:D3}"), so the pattern takes three or more.
    [GeneratedRegex(@"^ntm-(?<day>\d{8})(?:\.(?<idx>\d{3,9}))?\.jsonl$", RegexOptions.CultureInvariant)]
    private static partial Regex NamePattern();

    private sealed class LogFile(string path, DateOnly day, int index, long length)
    {
        public string Path { get; } = path;

        public DateOnly Day { get; } = day;

        public int Index { get; } = index;

        public long Length { get; } = length;

        public bool Kept { get; set; }
    }
}
