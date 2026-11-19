using Microsoft.Extensions.Time.Testing;
using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Ipc.SecurityTests.TestSupport;
using Ntm.Service.Ipc;

namespace Ntm.Ipc.SecurityTests.Integration;

// FakeTimeProvider: the token bucket is frozen, so the outcome is deterministic. IoTimeout is 5 s of fake time and the
// tests advance at most 1 s, so no server deadline fires.
[Trait("Category", "Integration")]
public class RateLimitPipeTests
{
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(5);

    [Fact]
    public async Task RateLimit_OverPipe_RateLimited()
    {
        var time = new FakeTimeProvider();
        await using var server = await TestPipeServer.StartAsync(time: time, ioTimeout: Deadline, maxSessionsPerSid: 8);

        for (var i = 0; i < 20; i++)
        {
            Assert.True((await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus))).Ok, $"request {i + 1} of the burst");
        }

        var limited = await server.CallAsync<NoData>(TestPipeServer.Request(IpcOperation.GetStatus));

        Assert.False(limited.Ok);
        Assert.Equal(IpcErrorCode.RateLimited, limited.Error!.Code);
        Assert.Equal(500, limited.Error.RetryAfterMs);
        Assert.Equal("req-1", limited.RequestId);
        Assert.Equal(20, server.Handler.Calls.Count);
        Assert.Contains(server.Audit.Events, e => e.Kind == IpcAuditKind.RateLimited && e.Code == IpcErrorCode.RateLimited);
    }

    [Fact]
    public async Task RateLimit_BucketRefillsWithTime()
    {
        var time = new FakeTimeProvider();
        await using var server = await TestPipeServer.StartAsync(time: time, ioTimeout: Deadline, maxSessionsPerSid: 8);
        for (var i = 0; i < 20; i++)
        {
            _ = await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus));
        }

        Assert.Equal(IpcErrorCode.RateLimited, (await server.CallAsync<NoData>(TestPipeServer.Request(IpcOperation.GetStatus))).Error!.Code);
        time.Advance(TimeSpan.FromSeconds(1));

        Assert.True((await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus))).Ok);
    }

    [Fact]
    public async Task Diagnostics_SecondRunWithin30Seconds_RateLimitedWithRetryAfter()
    {
        var time = new FakeTimeProvider();
        await using var server = await TestPipeServer.StartAsync(time: time, ioTimeout: Deadline, maxSessionsPerSid: 8);

        var first = await server.CallAsync<DiagnosticsRunAcceptedDto>(TestPipeServer.Request(IpcOperation.RunApprovedDiagnostics));
        var second = await server.CallAsync<NoData>(TestPipeServer.Request(IpcOperation.RunApprovedDiagnostics));

        Assert.True(first.Ok);
        Assert.Equal(IpcErrorCode.RateLimited, second.Error!.Code);
        Assert.Equal(30_000, second.Error.RetryAfterMs);
        Assert.Single(server.Handler.Calls);
    }
}
