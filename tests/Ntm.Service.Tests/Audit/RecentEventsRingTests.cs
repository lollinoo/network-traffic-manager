using Ntm.Service.Audit;

namespace Ntm.Service.Tests.Audit;

public class RecentEventsRingTests
{
    private static AuditRecord Record(long sequence, IReadOnlyDictionary<string, string>? context = null, int? eventId = 1000) =>
        new(
            sequence,
            new DateTimeOffset(2026, 11, 19, 10, 0, 0, TimeSpan.Zero).AddSeconds(sequence),
            eventId,
            AuditSeverity.Information,
            "CODE_" + sequence,
            "1.0.0",
            "policy-1",
            3,
            "CORR" + sequence,
            "Monitoring",
            context ?? new Dictionary<string, string>(),
            0);

    private static RecentEventsRing Filled(int capacity, int count)
    {
        var ring = new RecentEventsRing(capacity);
        for (var i = 1; i <= count; i++)
        {
            ring.Write(Record(i));
        }

        return ring;
    }

    [Fact]
    public void Constructor_NonPositiveCapacity_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new RecentEventsRing(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new RecentEventsRing(-1));
    }

    [Fact]
    public void Read_Empty_ReturnsEmptyPageWithoutCursor()
    {
        var page = new RecentEventsRing(5).Read(null, 10);

        Assert.Empty(page.Items);
        Assert.Null(page.NextCursor);
    }

    [Fact]
    public void Read_FirstPage_IsNewestFirstWithProjectedFields()
    {
        var ring = new RecentEventsRing(5);
        ring.Write(Record(1, eventId: null));
        ring.Write(Record(2));

        var page = ring.Read(null, 10);

        Assert.Equal([2L, 1L], page.Items.Select(e => e.Sequence));
        var newest = page.Items[0];
        Assert.Equal(Record(2).Utc, newest.Utc);
        Assert.Equal(1000, newest.EventId);
        Assert.Equal(AuditSeverity.Information, newest.Severity);
        Assert.Equal("CODE_2", newest.Code);
        Assert.Equal("CORR2", newest.CorrelationId);
        Assert.Null(page.Items[1].EventId);
        Assert.Null(page.NextCursor);
    }

    [Fact]
    public void Write_BeyondCapacity_OverwritesOldest()
    {
        var ring = Filled(3, 5);

        var page = ring.Read(null, 100);

        Assert.Equal([5L, 4L, 3L], page.Items.Select(e => e.Sequence));
        Assert.Null(page.NextCursor);
    }

    [Fact]
    public void Read_CursorPaging_NoGapsOrDuplicates()
    {
        var ring = Filled(500, 730);
        var seen = new List<long>();
        long? cursor = null;
        var pages = 0;

        do
        {
            var page = ring.Read(cursor, 100);
            seen.AddRange(page.Items.Select(e => e.Sequence));
            cursor = page.NextCursor;
            pages++;
        }
        while (cursor is not null);

        Assert.Equal(5, pages);
        Assert.Equal(Enumerable.Range(231, 500).Select(i => (long)i).Reverse(), seen);
    }

    [Fact]
    public void Read_ExactlyOnePage_HasNoNextCursor()
    {
        var page = Filled(10, 4).Read(null, 4);

        Assert.Equal(4, page.Items.Count);
        Assert.Null(page.NextCursor);
    }

    [Fact]
    public void Read_NextCursor_IsLastReturnedSequence()
    {
        var page = Filled(10, 6).Read(null, 2);

        Assert.Equal([6L, 5L], page.Items.Select(e => e.Sequence));
        Assert.Equal(5, page.NextCursor);
    }

    [Fact]
    public void Read_CursorOlderThanRetained_ReturnsEmpty()
    {
        var page = Filled(3, 10).Read(8, 10);

        Assert.Empty(page.Items);
        Assert.Null(page.NextCursor);
    }

    [Fact]
    public void Read_CursorAboveNewest_ReturnsFirstPage()
    {
        var page = Filled(5, 3).Read(99, 10);

        Assert.Equal([3L, 2L, 1L], page.Items.Select(e => e.Sequence));
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-5L)]
    public void Read_InvalidCursor_ReturnsFirstPage(long cursor)
    {
        var page = Filled(5, 3).Read(cursor, 10);

        Assert.Equal([3L, 2L, 1L], page.Items.Select(e => e.Sequence));
    }

    [Theory]
    [InlineData(0, 1)]
    [InlineData(-3, 1)]
    [InlineData(1, 1)]
    [InlineData(100, 100)]
    [InlineData(101, 100)]
    [InlineData(int.MaxValue, 100)]
    public void Read_PageSize_IsClampedToOneToHundred(int requested, int expected)
    {
        var page = Filled(500, 300).Read(null, requested);

        Assert.Equal(expected, page.Items.Count);
    }

    [Fact]
    public void Write_VisibleContextKeys_AreKept()
    {
        var context = new Dictionary<string, string>
        {
            ["vpnState"] = "Connected",
            ["probeId"] = "dns-internal",
            ["result"] = "Failed",
            ["count"] = "3",
            ["reason"] = "Timeout",
            ["exceptionId"] = "exc-1",
        };
        var ring = new RecentEventsRing(5);
        ring.Write(Record(1, context));

        var stored = ring.Read(null, 1).Items[0].Context;

        Assert.Equal(context.OrderBy(p => p.Key), stored.OrderBy(p => p.Key));
    }

    [Fact]
    public void Write_HiddenContextKeys_AreNeverStored()
    {
        var context = new Dictionary<string, string>
        {
            ["callerSid"] = "S-1-5-21-1111111111-2222222222-3333333333-1001",
            ["prefix"] = "10.20.0.0/16",
            ["interfaceGuid"] = "6f9619ff-8b86-d011-b42d-00c04fc964ff",
            ["exceptionType"] = "System.InvalidOperationException",
            ["runId"] = "abc",
            ["probeId"] = "dns-internal",
        };
        var ring = new RecentEventsRing(5);
        ring.Write(Record(1, context));

        var stored = ring.Read(null, 1).Items[0].Context;

        Assert.Equal(["probeId"], stored.Keys);
        var values = string.Join('|', stored.Values);
        Assert.DoesNotContain("S-1-5-21", values);
        Assert.DoesNotContain("10.20.0.0", values);
        Assert.DoesNotContain("6f9619ff", values);
        Assert.DoesNotContain("InvalidOperation", values);
    }

    [Fact]
    public void Write_ContextMutatedAfterwards_DoesNotChangeStoredEvent()
    {
        var context = new Dictionary<string, string> { ["probeId"] = "a" };
        var ring = new RecentEventsRing(5);
        ring.Write(Record(1, context));

        context["probeId"] = "changed";

        Assert.Equal("a", ring.Read(null, 1).Items[0].Context["probeId"]);
    }

    [Fact]
    public void Write_ConcurrentWritersAndReaders_KeepRingConsistent()
    {
        var ring = new RecentEventsRing(50);
        var next = 0L;

        Parallel.For(0, 8, _ =>
        {
            for (var i = 0; i < 500; i++)
            {
                ring.Write(Record(Interlocked.Increment(ref next)));
                Assert.True(ring.Read(null, 100).Items.Count <= 50);
            }
        });

        var final = ring.Read(null, 100).Items;
        Assert.Equal(50, final.Count);
        Assert.Equal(50, final.Select(e => e.Sequence).Distinct().Count());
    }
}
