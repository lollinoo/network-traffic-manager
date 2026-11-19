using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Time.Testing;
using Ntm.Service.Audit;

namespace Ntm.Service.Tests.Audit;

public sealed class RotatingJsonlWriterTests : IDisposable
{
    private const long MiB = 1024 * 1024;

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "ntm-jsonl-" + Guid.NewGuid().ToString("N"));
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 3, 10, 12, 0, 0, TimeSpan.Zero));

    public void Dispose()
    {
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private RotatingJsonlWriter NewWriter(long maxFileBytes = 50 * MiB, int retentionDays = 30, long quotaBytes = 500 * MiB) =>
        new(_dir, _time, maxFileBytes, retentionDays, quotaBytes);

    private static byte[] Line(string text) => Encoding.UTF8.GetBytes(text);

    // 9 bytes plus the newline: exactly 10 bytes on disk.
    private static byte[] TenByteRecord(int n) => Line(string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{{\"n\":{n:D3}}}"));

    private string[] FileNames() => [.. Directory.GetFiles(_dir).Select(p => Path.GetFileName(p)!).Order(StringComparer.Ordinal)];

    private string Read(string name)
    {
        using var fs = new FileStream(Path.Combine(_dir, name), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(fs, Encoding.UTF8);
        return reader.ReadToEnd();
    }

    private void Seed(string name, int bytes)
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllBytes(Path.Combine(_dir, name), new byte[bytes]);
    }

    [Fact]
    public void Append_FirstRecord_CreatesDirectoryAndDayFile()
    {
        using var writer = NewWriter();

        writer.Append(Line("{\"a\":1}"));

        Assert.Equal(["ntm-20260310.jsonl"], FileNames());
    }

    [Fact]
    public void Append_SeveralRecords_OneParseableJsonObjectPerLine()
    {
        using var writer = NewWriter();

        writer.Append(Line("{\"a\":1}"));
        writer.Append(Line("{\"a\":2,\"s\":\"x y\"}"));
        writer.Append(Line("{\"a\":3}"));

        string[] lines = Read("ntm-20260310.jsonl").Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(3, lines.Length);
        for (int i = 0; i < lines.Length; i++)
        {
            using JsonDocument doc = JsonDocument.Parse(lines[i]);
            Assert.Equal(JsonValueKind.Object, doc.RootElement.ValueKind);
            Assert.Equal(i + 1, doc.RootElement.GetProperty("a").GetInt32());
        }

        Assert.EndsWith("\n", Read("ntm-20260310.jsonl"), StringComparison.Ordinal);
    }

    [Fact]
    public void Append_WhileWriterOpen_RecordIsReadableImmediately()
    {
        using var writer = NewWriter();

        writer.Append(Line("{\"a\":1}"));
        Assert.Equal("{\"a\":1}\n", Read("ntm-20260310.jsonl"));

        writer.Append(Line("{\"a\":2}"));
        Assert.Equal("{\"a\":1}\n{\"a\":2}\n", Read("ntm-20260310.jsonl"));
    }

    [Fact]
    public void Append_UtcDayChange_RollsToNewDayFile()
    {
        using var writer = NewWriter();
        writer.Append(Line("{\"d\":1}"));

        _time.SetUtcNow(new DateTimeOffset(2026, 3, 11, 0, 0, 1, TimeSpan.Zero));
        writer.Append(Line("{\"d\":2}"));

        Assert.Equal(["ntm-20260310.jsonl", "ntm-20260311.jsonl"], FileNames());
        Assert.Equal("{\"d\":1}\n", Read("ntm-20260310.jsonl"));
        Assert.Equal("{\"d\":2}\n", Read("ntm-20260311.jsonl"));
    }

    [Fact]
    public void Append_LocalMidnightButSameUtcDay_DoesNotRoll()
    {
        _time.SetLocalTimeZone(TimeZoneInfo.CreateCustomTimeZone("plus5", TimeSpan.FromHours(5), "plus5", "plus5"));
        _time.SetUtcNow(new DateTimeOffset(2026, 3, 10, 18, 59, 0, TimeSpan.Zero));
        using var writer = NewWriter();
        writer.Append(Line("{\"d\":1}"));

        _time.SetUtcNow(new DateTimeOffset(2026, 3, 10, 19, 1, 0, TimeSpan.Zero));
        writer.Append(Line("{\"d\":2}"));

        Assert.Equal(["ntm-20260310.jsonl"], FileNames());
    }

    [Fact]
    public void Append_SizeCapReached_RollsWithNumberedSuffixes()
    {
        using var writer = NewWriter(maxFileBytes: 20);

        for (int i = 1; i <= 5; i++)
        {
            writer.Append(TenByteRecord(i));
        }

        Assert.Equal(["ntm-20260310.001.jsonl", "ntm-20260310.002.jsonl", "ntm-20260310.jsonl"], FileNames());
        Assert.Equal("{\"n\":001}\n{\"n\":002}\n", Read("ntm-20260310.jsonl"));
        Assert.Equal("{\"n\":003}\n{\"n\":004}\n", Read("ntm-20260310.001.jsonl"));
        Assert.Equal("{\"n\":005}\n", Read("ntm-20260310.002.jsonl"));
    }

    [Fact]
    public void Append_FileIsExactlyAtCap_DoesNotRollUntilNextRecord()
    {
        using var writer = NewWriter(maxFileBytes: 20);

        writer.Append(TenByteRecord(1));
        writer.Append(TenByteRecord(2));

        Assert.Equal(["ntm-20260310.jsonl"], FileNames());
        Assert.Equal(20, new FileInfo(Path.Combine(_dir, "ntm-20260310.jsonl")).Length);
    }

    [Fact]
    public void Append_NewDayAfterSizeRolls_RestartsAtUnsuffixedFile()
    {
        using var writer = NewWriter(maxFileBytes: 10);
        writer.Append(TenByteRecord(1));
        writer.Append(TenByteRecord(2));

        _time.SetUtcNow(new DateTimeOffset(2026, 3, 11, 8, 0, 0, TimeSpan.Zero));
        writer.Append(TenByteRecord(3));

        Assert.Equal(["ntm-20260310.001.jsonl", "ntm-20260310.jsonl", "ntm-20260311.jsonl"], FileNames());
    }

    [Fact]
    public void Append_AfterRestart_ResumesNewestFileOfTheDay()
    {
        using (var first = NewWriter(maxFileBytes: 20))
        {
            for (int i = 1; i <= 3; i++)
            {
                first.Append(TenByteRecord(i));
            }
        }

        using var second = NewWriter(maxFileBytes: 20);
        second.Append(TenByteRecord(4));
        second.Append(TenByteRecord(5));

        Assert.Equal(["ntm-20260310.001.jsonl", "ntm-20260310.002.jsonl", "ntm-20260310.jsonl"], FileNames());
        Assert.Equal("{\"n\":003}\n{\"n\":004}\n", Read("ntm-20260310.001.jsonl"));
        Assert.Equal("{\"n\":005}\n", Read("ntm-20260310.002.jsonl"));
    }

    [Fact]
    public void Append_ResumedFileAlreadyFull_RollsInsteadOfExceedingTheCap()
    {
        Seed("ntm-20260310.jsonl", 20);
        using var writer = NewWriter(maxFileBytes: 20);

        writer.Append(TenByteRecord(1));

        Assert.Equal(["ntm-20260310.001.jsonl", "ntm-20260310.jsonl"], FileNames());
        Assert.Equal(20, new FileInfo(Path.Combine(_dir, "ntm-20260310.jsonl")).Length);
        Assert.Equal("{\"n\":001}\n", Read("ntm-20260310.001.jsonl"));
    }

    [Fact]
    public void Append_NewDayWhoseNewestFileIsAlreadyFull_RollsInsteadOfExceedingTheCap()
    {
        Seed("ntm-20260311.jsonl", 20);
        using var writer = NewWriter(maxFileBytes: 20);
        writer.Append(TenByteRecord(1));

        _time.SetUtcNow(new DateTimeOffset(2026, 3, 11, 0, 0, 1, TimeSpan.Zero));
        writer.Append(TenByteRecord(2));

        Assert.Equal(["ntm-20260310.jsonl", "ntm-20260311.001.jsonl", "ntm-20260311.jsonl"], FileNames());
        Assert.Equal(20, new FileInfo(Path.Combine(_dir, "ntm-20260311.jsonl")).Length);
    }

    [Fact]
    public void Append_RollIndexBeyond999_FilesAreStillListedResumedAndPurged()
    {
        Seed("ntm-20260101.1000.jsonl", 10);
        Seed("ntm-20260310.1000.jsonl", 20);
        using var writer = NewWriter(maxFileBytes: 20);

        writer.Append(TenByteRecord(1));

        Assert.Equal(["ntm-20260310.1000.jsonl", "ntm-20260310.1001.jsonl"], FileNames());
        Assert.Equal("{\"n\":001}\n", Read("ntm-20260310.1001.jsonl"));
    }

    [Fact]
    public void Append_FilesOlderThanRetention_AreDeletedOthersKept()
    {
        Seed("ntm-20260206.jsonl", 10);
        Seed("ntm-20260207.001.jsonl", 10);
        Seed("ntm-20260208.jsonl", 10);
        Seed("notes.txt", 10);
        Seed("ntm-bad.jsonl", 10);
        using var writer = NewWriter(retentionDays: 30);

        writer.Append(Line("{\"a\":1}"));

        Assert.Equal(["notes.txt", "ntm-20260208.jsonl", "ntm-20260310.jsonl", "ntm-bad.jsonl"], FileNames());
    }

    [Fact]
    public void Append_DayRollsPastRetention_DeletesExpiredFile()
    {
        using var writer = NewWriter(retentionDays: 2);
        writer.Append(Line("{\"a\":1}"));

        _time.SetUtcNow(new DateTimeOffset(2026, 3, 12, 0, 0, 1, TimeSpan.Zero));
        writer.Append(Line("{\"a\":2}"));
        Assert.Contains("ntm-20260310.jsonl", FileNames());

        _time.SetUtcNow(new DateTimeOffset(2026, 3, 13, 0, 0, 1, TimeSpan.Zero));
        writer.Append(Line("{\"a\":3}"));

        Assert.Equal(["ntm-20260312.jsonl", "ntm-20260313.jsonl"], FileNames());
    }

    [Fact]
    public void Append_TotalOverQuotaAtStart_DeletesOldestFirst()
    {
        Seed("ntm-20260301.jsonl", 100);
        Seed("ntm-20260302.jsonl", 100);
        Seed("ntm-20260303.jsonl", 100);
        using var writer = NewWriter(quotaBytes: 250);

        writer.Append(Line("{\"a\":1}"));

        Assert.Equal(["ntm-20260302.jsonl", "ntm-20260303.jsonl", "ntm-20260310.jsonl"], FileNames());
    }

    [Fact]
    public void Append_QuotaExceededByGrowth_DeletesOldestKeepsCurrent()
    {
        Seed("ntm-20260301.jsonl", 100);
        Seed("ntm-20260302.jsonl", 100);
        using var writer = NewWriter(maxFileBytes: 1000, quotaBytes: 250);
        writer.Append(TenByteRecord(1));
        Assert.Equal(3, FileNames().Length);

        for (int i = 2; i <= 6; i++)
        {
            writer.Append(TenByteRecord(i));
        }

        // 200 old + 60 current > 250: the oldest goes, the current file stays.
        Assert.Equal(["ntm-20260302.jsonl", "ntm-20260310.jsonl"], FileNames());
        Assert.Equal(60, new FileInfo(Path.Combine(_dir, "ntm-20260310.jsonl")).Length);
    }

    [Fact]
    public void Append_SizeRollsUnderSmallQuota_TotalNeverExceedsQuotaAndOldestGoesFirst()
    {
        using var writer = NewWriter(maxFileBytes: 20, quotaBytes: 40);

        for (int i = 1; i <= 8; i++)
        {
            writer.Append(TenByteRecord(i));
        }

        long total = Directory.GetFiles(_dir).Sum(p => new FileInfo(p).Length);
        Assert.True(total <= 40, $"total {total}");
        Assert.DoesNotContain("ntm-20260310.jsonl", FileNames());
        Assert.Contains("{\"n\":008}\n", Read(FileNames()[^1]), StringComparison.Ordinal);
    }

    [Fact]
    public void Configure_LowerQuota_PurgesImmediately()
    {
        Seed("ntm-20260301.jsonl", 100);
        Seed("ntm-20260302.jsonl", 100);
        using var writer = NewWriter();
        writer.Append(Line("{\"a\":1}"));
        Assert.Equal(3, FileNames().Length);

        writer.Configure(50 * MiB, 30, 120);

        Assert.Equal(["ntm-20260302.jsonl", "ntm-20260310.jsonl"], FileNames());
    }

    [Fact]
    public void Configure_LowerMaxFileBytes_AppliesToNextRecord()
    {
        using var writer = NewWriter();
        writer.Append(TenByteRecord(1));

        writer.Configure(10, 30, 500 * MiB);
        writer.Append(TenByteRecord(2));

        Assert.Equal(["ntm-20260310.001.jsonl", "ntm-20260310.jsonl"], FileNames());
    }

    [Fact]
    public void Append_RecordLargerThanFileCap_IsDroppedAndCounted()
    {
        using var writer = NewWriter(maxFileBytes: 20);

        writer.Append(Line("{\"too\":\"long for the cap\"}"));
        writer.Append(TenByteRecord(1));

        Assert.Equal(1, writer.DroppedCount);
        Assert.Equal("{\"n\":001}\n", Read("ntm-20260310.jsonl"));
    }

    [Fact]
    public void Append_DirectoryCannotBeCreated_DoesNotThrowAndCountsDrop()
    {
        string blocker = Path.Combine(Path.GetTempPath(), "ntm-jsonl-blocker-" + Guid.NewGuid().ToString("N"));
        File.WriteAllText(blocker, "x");
        try
        {
            using var writer = new RotatingJsonlWriter(Path.Combine(blocker, "logs"), _time, MiB, 30, 500 * MiB);

            writer.Append(Line("{\"a\":1}"));
            writer.Append(Line("{\"a\":2}"));

            Assert.Equal(2, writer.DroppedCount);
        }
        finally
        {
            File.Delete(blocker);
        }
    }

    [Fact]
    public void Append_FileLockedExclusivelyThenReleased_DropsThenRecovers()
    {
        Directory.CreateDirectory(_dir);
        string path = Path.Combine(_dir, "ntm-20260310.jsonl");
        using var writer = NewWriter();

        using (new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
        {
            writer.Append(Line("{\"a\":1}"));
        }

        writer.Append(Line("{\"a\":2}"));

        Assert.Equal(1, writer.DroppedCount);
        Assert.Equal("{\"a\":2}\n", Read("ntm-20260310.jsonl"));
    }

    [Fact]
    public void Append_AfterDispose_DoesNothing()
    {
        var writer = NewWriter();
        writer.Append(Line("{\"a\":1}"));
        writer.Dispose();

        writer.Append(Line("{\"a\":2}"));

        Assert.Equal("{\"a\":1}\n", Read("ntm-20260310.jsonl"));
    }

    [Fact]
    public void JsonlAuditSink_Write_EmitsCompactCamelCaseLineWithStringEnums()
    {
        using var writer = NewWriter();
        var sink = new JsonlAuditSink(writer);
        var record = new AuditRecord(
            7, _time.GetUtcNow(), 1200, AuditSeverity.Warning, "POLICY_ACCEPTED", "1.2.3", "p-1", 4, "ABCDEFGHJKLM", "Monitoring",
            new Dictionary<string, string> { ["probeId"] = "dns-1", ["reason"] = "line\nbreak \"quoted\"" }, 2);

        sink.Write(record);

        string text = Read("ntm-20260310.jsonl");
        Assert.Single(text.Split('\n', StringSplitOptions.RemoveEmptyEntries));
        Assert.EndsWith("\n", text, StringComparison.Ordinal);
        using JsonDocument doc = JsonDocument.Parse(text);
        JsonElement root = doc.RootElement;
        Assert.Equal(7, root.GetProperty("sequence").GetInt64());
        Assert.Equal(1200, root.GetProperty("eventId").GetInt32());
        Assert.Equal("Warning", root.GetProperty("severity").GetString());
        Assert.Equal("POLICY_ACCEPTED", root.GetProperty("code").GetString());
        Assert.Equal("1.2.3", root.GetProperty("agentVersion").GetString());
        Assert.Equal("p-1", root.GetProperty("policyId").GetString());
        Assert.Equal(4, root.GetProperty("policyRevision").GetInt64());
        Assert.Equal("ABCDEFGHJKLM", root.GetProperty("correlationId").GetString());
        Assert.Equal("Monitoring", root.GetProperty("state").GetString());
        Assert.Equal(2, root.GetProperty("suppressed").GetInt32());
        Assert.Equal("dns-1", root.GetProperty("context").GetProperty("probeId").GetString());
        Assert.Equal("line\nbreak \"quoted\"", root.GetProperty("context").GetProperty("reason").GetString());
        Assert.DoesNotContain("  ", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Append_ConcurrentWriters_EveryLineIsComplete()
    {
        using var writer = NewWriter(maxFileBytes: 2000);

        Parallel.For(0, 8, t =>
        {
            for (int i = 0; i < 100; i++)
            {
                writer.Append(Line(string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{{\"t\":{t},\"i\":{i}}}")));
            }
        });

        int count = 0;
        foreach (string name in FileNames())
        {
            foreach (string line in Read(name).Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                using JsonDocument doc = JsonDocument.Parse(line);
                Assert.Equal(JsonValueKind.Object, doc.RootElement.ValueKind);
                count++;
            }
        }

        Assert.Equal(800, count);
    }
}
