using Microsoft.Extensions.Time.Testing;
using Ntm.Contracts;
using Ntm.Service.Ipc;

namespace Ntm.Ipc.SecurityTests.Unit;

public class IpcRateLimiterTests
{
    private const string SidA = "S-1-5-21-1-2-3-1001";
    private const string SidB = "S-1-5-21-1-2-3-1002";

    private static IpcRateLimiter Create(FakeTimeProvider time, IpcRateLimits? limits = null, int maxSessionsPerSid = 2) =>
        new(time, limits ?? new IpcRateLimits(), maxSessionsPerSid);

    [Fact]
    public void TryAcquireRequest_BurstExhausted_RetryAfterIsOneRefillInterval()
    {
        var time = new FakeTimeProvider();
        var limiter = Create(time);

        for (var i = 0; i < 20; i++)
        {
            Assert.Null(limiter.TryAcquireRequest(SidA));
        }

        Assert.Equal(TimeSpan.FromMilliseconds(500), limiter.TryAcquireRequest(SidA));
    }

    [Fact]
    public void TryAcquireRequest_PartiallyRefilled_RetryAfterShrinks()
    {
        var time = new FakeTimeProvider();
        var limiter = Create(time);
        for (var i = 0; i < 20; i++)
        {
            Assert.Null(limiter.TryAcquireRequest(SidA));
        }

        time.Advance(TimeSpan.FromMilliseconds(200));

        Assert.Equal(TimeSpan.FromMilliseconds(300), limiter.TryAcquireRequest(SidA));
    }

    [Fact]
    public void TryAcquireRequest_AfterOneSecond_RefillsTwoTokens()
    {
        var time = new FakeTimeProvider();
        var limiter = Create(time);
        for (var i = 0; i < 20; i++)
        {
            Assert.Null(limiter.TryAcquireRequest(SidA));
        }

        time.Advance(TimeSpan.FromSeconds(1));

        Assert.Null(limiter.TryAcquireRequest(SidA));
        Assert.Null(limiter.TryAcquireRequest(SidA));
        Assert.NotNull(limiter.TryAcquireRequest(SidA));
    }

    [Fact]
    public void TryAcquireRequest_LongIdle_RefillCapsAtBurst()
    {
        var time = new FakeTimeProvider();
        var limiter = Create(time);
        for (var i = 0; i < 20; i++)
        {
            Assert.Null(limiter.TryAcquireRequest(SidA));
        }

        time.Advance(TimeSpan.FromMinutes(5));

        for (var i = 0; i < 20; i++)
        {
            Assert.Null(limiter.TryAcquireRequest(SidA));
        }

        Assert.NotNull(limiter.TryAcquireRequest(SidA));
    }

    [Fact]
    public void TryAcquireRequest_OneSidExhausted_OtherSidUnaffected()
    {
        var time = new FakeTimeProvider();
        var limiter = Create(time);
        for (var i = 0; i < 20; i++)
        {
            Assert.Null(limiter.TryAcquireRequest(SidA));
        }

        Assert.NotNull(limiter.TryAcquireRequest(SidA));
        Assert.Null(limiter.TryAcquireRequest(SidB));
    }

    [Fact]
    public void TryAcquireRequest_CustomLimits_AreHonoured()
    {
        var time = new FakeTimeProvider();
        var limiter = Create(time, new IpcRateLimits(RequestBurst: 3, RequestsPerSecond: 1));

        for (var i = 0; i < 3; i++)
        {
            Assert.Null(limiter.TryAcquireRequest(SidA));
        }

        Assert.Equal(TimeSpan.FromSeconds(1), limiter.TryAcquireRequest(SidA));
    }

    [Theory]
    [InlineData(IpcOperation.RunApprovedDiagnostics, 30)]
    [InlineData(IpcOperation.ExportDiagnosticReport, 10)]
    [InlineData(IpcOperation.ReloadPolicy, 30)]
    public void TryAcquireOperation_WithinInterval_ReturnsExactRetryAfter(IpcOperation op, int intervalSeconds)
    {
        var time = new FakeTimeProvider();
        var limiter = Create(time);

        Assert.Null(limiter.TryAcquireOperation(SidA, op));

        time.Advance(TimeSpan.FromSeconds(4));
        Assert.Equal(TimeSpan.FromSeconds(intervalSeconds - 4), limiter.TryAcquireOperation(SidA, op));

        time.Advance(TimeSpan.FromSeconds(intervalSeconds - 4));
        Assert.Null(limiter.TryAcquireOperation(SidA, op));
    }

    [Fact]
    public void TryAcquireOperation_RejectedAttempt_DoesNotExtendWindow()
    {
        var time = new FakeTimeProvider();
        var limiter = Create(time);
        Assert.Null(limiter.TryAcquireOperation(SidA, IpcOperation.RunApprovedDiagnostics));

        time.Advance(TimeSpan.FromSeconds(29));
        Assert.NotNull(limiter.TryAcquireOperation(SidA, IpcOperation.RunApprovedDiagnostics));

        time.Advance(TimeSpan.FromSeconds(1));
        Assert.Null(limiter.TryAcquireOperation(SidA, IpcOperation.RunApprovedDiagnostics));
    }

    [Fact]
    public void TryAcquireOperation_DifferentOperationsAndSids_AreIndependent()
    {
        var time = new FakeTimeProvider();
        var limiter = Create(time);
        Assert.Null(limiter.TryAcquireOperation(SidA, IpcOperation.RunApprovedDiagnostics));

        Assert.Null(limiter.TryAcquireOperation(SidA, IpcOperation.ExportDiagnosticReport));
        Assert.Null(limiter.TryAcquireOperation(SidA, IpcOperation.ReloadPolicy));
        Assert.Null(limiter.TryAcquireOperation(SidB, IpcOperation.RunApprovedDiagnostics));
        Assert.NotNull(limiter.TryAcquireOperation(SidA, IpcOperation.RunApprovedDiagnostics));
    }

    [Theory]
    [InlineData(IpcOperation.GetStatus)]
    [InlineData(IpcOperation.GetSnapshotSummary)]
    [InlineData(IpcOperation.GetRecentEvents)]
    [InlineData(IpcOperation.Unknown)]
    public void TryAcquireOperation_OperationWithoutInterval_IsNeverLimited(IpcOperation op)
    {
        var limiter = Create(new FakeTimeProvider());

        for (var i = 0; i < 5; i++)
        {
            Assert.Null(limiter.TryAcquireOperation(SidA, op));
        }
    }

    [Fact]
    public void TryAcquireOperation_CustomIntervals_AreHonoured()
    {
        var time = new FakeTimeProvider();
        var limiter = Create(time, new IpcRateLimits(DiagnosticsInterval: TimeSpan.FromSeconds(5)));
        Assert.Null(limiter.TryAcquireOperation(SidA, IpcOperation.RunApprovedDiagnostics));

        Assert.Equal(TimeSpan.FromSeconds(5), limiter.TryAcquireOperation(SidA, IpcOperation.RunApprovedDiagnostics));
    }

    [Fact]
    public void TryEnterSession_ThirdConcurrentSession_IsRejected()
    {
        var limiter = Create(new FakeTimeProvider());

        Assert.True(limiter.TryEnterSession(SidA));
        Assert.True(limiter.TryEnterSession(SidA));
        Assert.False(limiter.TryEnterSession(SidA));
        Assert.True(limiter.TryEnterSession(SidB));
    }

    [Fact]
    public void TryEnterSession_AfterExit_FreesASlot()
    {
        var limiter = Create(new FakeTimeProvider());
        Assert.True(limiter.TryEnterSession(SidA));
        Assert.True(limiter.TryEnterSession(SidA));
        Assert.False(limiter.TryEnterSession(SidA));

        limiter.ExitSession(SidA);

        Assert.True(limiter.TryEnterSession(SidA));
        Assert.False(limiter.TryEnterSession(SidA));
    }

    [Fact]
    public void ExitSession_UnknownSidOrExtraExit_IsHarmless()
    {
        var limiter = Create(new FakeTimeProvider());

        limiter.ExitSession(SidA);
        Assert.True(limiter.TryEnterSession(SidA));
        limiter.ExitSession(SidA);
        limiter.ExitSession(SidA);

        Assert.True(limiter.TryEnterSession(SidA));
        Assert.True(limiter.TryEnterSession(SidA));
        Assert.False(limiter.TryEnterSession(SidA));
    }

    [Fact]
    public void TryEnterSession_CustomCap_IsHonoured()
    {
        var limiter = Create(new FakeTimeProvider(), maxSessionsPerSid: 1);

        Assert.True(limiter.TryEnterSession(SidA));
        Assert.False(limiter.TryEnterSession(SidA));
    }

    [Fact]
    public void TryEnterSession_TableFullOfActiveSids_RejectsNewSidAndKeepsExisting()
    {
        var limiter = Create(new FakeTimeProvider(), new IpcRateLimits(MaxTrackedSids: 3));
        Assert.True(limiter.TryEnterSession("s1"));
        Assert.True(limiter.TryEnterSession("s2"));
        Assert.True(limiter.TryEnterSession("s3"));

        Assert.False(limiter.TryEnterSession("s4"));
        Assert.Equal(3, limiter.TrackedSidCount);
        Assert.True(limiter.TryEnterSession("s1"));
    }

    [Fact]
    public void TryEnterSession_TableFullButIdleEntryPastEviction_EvictsIt()
    {
        var time = new FakeTimeProvider();
        var limiter = Create(time, new IpcRateLimits(MaxTrackedSids: 3));
        Assert.True(limiter.TryEnterSession("s1"));
        Assert.True(limiter.TryEnterSession("s2"));
        Assert.True(limiter.TryEnterSession("s3"));
        limiter.ExitSession("s1");

        // s1 is idle but not yet for 10 minutes
        time.Advance(TimeSpan.FromMinutes(10) - TimeSpan.FromMilliseconds(1));
        Assert.False(limiter.TryEnterSession("s4"));

        time.Advance(TimeSpan.FromMilliseconds(1));
        Assert.True(limiter.TryEnterSession("s4"));
        Assert.Equal(3, limiter.TrackedSidCount);
    }

    [Fact]
    public void TryEnterSession_ActiveSessionsAreNeverEvicted_EvenWhenOld()
    {
        var time = new FakeTimeProvider();
        var limiter = Create(time, new IpcRateLimits(MaxTrackedSids: 2));
        Assert.True(limiter.TryEnterSession("s1"));
        Assert.True(limiter.TryEnterSession("s2"));

        time.Advance(TimeSpan.FromHours(1));

        Assert.False(limiter.TryEnterSession("s3"));
        Assert.Equal(2, limiter.TrackedSidCount);
        Assert.True(limiter.TryEnterSession("s1"));
        Assert.False(limiter.TryEnterSession("s1"));
    }

    [Fact]
    public void TryAcquireRequest_TableFullOfActiveSids_RejectsNewSidWithRetryAfter()
    {
        var limiter = Create(new FakeTimeProvider(), new IpcRateLimits(MaxTrackedSids: 1));
        Assert.True(limiter.TryEnterSession("s1"));

        var retryAfter = limiter.TryAcquireRequest("s2");

        Assert.NotNull(retryAfter);
        Assert.True(retryAfter > TimeSpan.Zero);
        Assert.Equal(1, limiter.TrackedSidCount);
        Assert.Null(limiter.TryAcquireRequest("s1"));
    }

    [Fact]
    public void TryAcquireOperation_TableFullOfActiveSids_RejectsNewSidWithRetryAfter()
    {
        var limiter = Create(new FakeTimeProvider(), new IpcRateLimits(MaxTrackedSids: 1));
        Assert.True(limiter.TryEnterSession("s1"));

        Assert.NotNull(limiter.TryAcquireOperation("s2", IpcOperation.ReloadPolicy));
        Assert.Equal(1, limiter.TrackedSidCount);
    }

    [Fact]
    public void TryAcquireRequest_ManyDistinctSids_TableStaysBounded()
    {
        var time = new FakeTimeProvider();
        var limiter = Create(time, new IpcRateLimits(MaxTrackedSids: 16));

        for (var i = 0; i < 200; i++)
        {
            limiter.TryAcquireRequest($"sid-{i}");
            time.Advance(TimeSpan.FromMinutes(1));
            Assert.True(limiter.TrackedSidCount <= 16);
        }

        // 10 minute idle eviction keeps recent callers admitted
        Assert.Null(limiter.TryAcquireRequest("sid-latest"));
    }

    [Fact]
    public void TryAcquireRequest_ConcurrentCallers_NeverExceedBurst()
    {
        var limiter = Create(new FakeTimeProvider());
        var allowed = 0;

        Parallel.For(0, 400, _ =>
        {
            if (limiter.TryAcquireRequest(SidA) is null)
            {
                Interlocked.Increment(ref allowed);
            }
        });

        Assert.Equal(20, allowed);
    }

    [Fact]
    public void TryAcquireOperation_ConcurrentCallers_AllowExactlyOne()
    {
        var limiter = Create(new FakeTimeProvider());
        var allowed = 0;

        Parallel.For(0, 200, _ =>
        {
            if (limiter.TryAcquireOperation(SidA, IpcOperation.RunApprovedDiagnostics) is null)
            {
                Interlocked.Increment(ref allowed);
            }
        });

        Assert.Equal(1, allowed);
    }

    [Fact]
    public void TryEnterSession_ConcurrentCallers_NeverExceedCap()
    {
        var limiter = Create(new FakeTimeProvider());
        var entered = 0;

        Parallel.For(0, 200, _ =>
        {
            if (limiter.TryEnterSession(SidA))
            {
                Interlocked.Increment(ref entered);
            }
        });

        Assert.Equal(2, entered);
    }

    [Fact]
    public void TryEnterSession_ConcurrentEnterExit_DoesNotCorruptCounts()
    {
        var limiter = Create(new FakeTimeProvider());

        Parallel.For(0, 2000, _ =>
        {
            if (limiter.TryEnterSession(SidA))
            {
                limiter.ExitSession(SidA);
            }
        });

        Assert.True(limiter.TryEnterSession(SidA));
        Assert.True(limiter.TryEnterSession(SidA));
        Assert.False(limiter.TryEnterSession(SidA));
    }

    [Fact]
    public void TryAcquireRequest_NullOrEmptySid_Throws()
    {
        var limiter = Create(new FakeTimeProvider());

        Assert.ThrowsAny<ArgumentException>(() => limiter.TryAcquireRequest(null!));
        Assert.ThrowsAny<ArgumentException>(() => limiter.TryEnterSession(string.Empty));
    }
}
