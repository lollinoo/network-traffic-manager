using Microsoft.Extensions.Time.Testing;
using Ntm.Service.Audit;

namespace Ntm.Service.Tests.Audit;

public sealed class AuditRateLimiterTests
{
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 11, 19, 10, 0, 0, TimeSpan.Zero));
    private readonly AuditRateLimiter _limiter = new();

    private static AuditEntry Entry(AuditEventId? id = AuditEventId.ConflictSuspended, string code = "ROUTE_CONFLICT", string? key = "ex-1") =>
        new(id, AuditSeverity.Error, code, "CORR", null, key);

    private bool Pass(AuditEntry entry, out int suppressed) => _limiter.TryPass(entry, _time.GetUtcNow(), out suppressed);

    [Fact]
    public void TryPass_NoRateKey_AlwaysPasses()
    {
        for (var i = 0; i < 5; i++)
        {
            Assert.True(Pass(Entry(key: null), out var suppressed));
            Assert.Equal(0, suppressed);
        }
    }

    [Fact]
    public void TryPass_RepeatWithinWindow_Suppressed()
    {
        Assert.True(Pass(Entry(), out _));
        _time.Advance(TimeSpan.FromMinutes(1));

        Assert.False(Pass(Entry(), out _));
        Assert.False(Pass(Entry(), out _));
    }

    [Fact]
    public void TryPass_AfterWindow_PassesAndReportsSuppressedCount()
    {
        Assert.True(Pass(Entry(), out _));
        Assert.False(Pass(Entry(), out _));
        Assert.False(Pass(Entry(), out _));
        _time.Advance(TimeSpan.FromMinutes(15));

        Assert.True(Pass(Entry(), out var suppressed));
        Assert.Equal(2, suppressed);
        Assert.False(Pass(Entry(), out _));
        _time.Advance(TimeSpan.FromMinutes(15));
        Assert.True(Pass(Entry(), out suppressed));
        Assert.Equal(1, suppressed);
    }

    [Fact]
    public void TryPass_WindowIsFixedFromFirstPass_NotExtendedBySuppressed()
    {
        Assert.True(Pass(Entry(), out _));
        _time.Advance(TimeSpan.FromMinutes(14));
        Assert.False(Pass(Entry(), out _));
        _time.Advance(TimeSpan.FromMinutes(1));

        Assert.True(Pass(Entry(), out var suppressed));
        Assert.Equal(1, suppressed);
    }

    [Fact]
    public void TryPass_DifferentRateKeyCodeOrEventId_IndependentBuckets()
    {
        Assert.True(Pass(Entry(), out _));

        Assert.True(Pass(Entry(key: "ex-2"), out _));
        Assert.True(Pass(Entry(code: "ENFORCEMENT_SUSPECTED"), out _));
        Assert.True(Pass(Entry(id: AuditEventId.IpcAccessDenied), out _));
        Assert.True(Pass(Entry(id: null), out _));
        Assert.False(Pass(Entry(), out _));
    }

    [Theory]
    [InlineData(1100, 60)]
    [InlineData(1600, 60)]
    [InlineData(1000, 300)]
    [InlineData(1302, 900)]
    [InlineData(1401, 900)]
    [InlineData(1500, 900)]
    public void TryPass_PerEventWindow_ReleasesExactlyAtWindowEnd(int eventId, int seconds)
    {
        var entry = Entry(id: (AuditEventId)eventId);
        Assert.True(Pass(entry, out _));

        _time.Advance(TimeSpan.FromSeconds(seconds - 1));
        Assert.False(Pass(entry, out _));
        _time.Advance(TimeSpan.FromSeconds(1));
        Assert.True(Pass(entry, out _));
    }

    [Fact]
    public void TryPass_TableFull_NewKeysStillPass()
    {
        for (var i = 0; i < AuditRateLimiter.MaxTrackedKeys + 10; i++)
        {
            Assert.True(Pass(Entry(key: "k" + i), out _));
        }

        Assert.True(Pass(Entry(key: "another"), out _));
    }

    [Fact]
    public void TryPass_TableFull_ExpiredBucketsPurged()
    {
        for (var i = 0; i < AuditRateLimiter.MaxTrackedKeys; i++)
        {
            Pass(Entry(key: "k" + i), out _);
        }

        _time.Advance(TimeSpan.FromMinutes(16));

        Assert.True(Pass(Entry(key: "fresh"), out _));
        Assert.False(Pass(Entry(key: "fresh"), out _));
    }
}
