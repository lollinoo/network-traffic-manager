using System.Diagnostics;
using System.Text;
using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Ipc.SecurityTests.TestSupport;

namespace Ntm.Ipc.SecurityTests.Integration;

// Real clock, IoTimeout 500 ms (the TestPipeServer default).
[Trait("Category", "Integration")]
public class TimeoutTests
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(4);

    [Fact]
    public async Task Slowloris_ClosedWithinDeadline()
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();
        var json = Encoding.UTF8.GetBytes("{\"version\":1,\"requestId\":\"slow\",\"operation\":\"GetStatus\"}");
        var frame = new byte[IpcFrameCodec.HeaderSize + json.Length];
        BitConverter.TryWriteBytes(frame, json.Length);
        json.CopyTo(frame, IpcFrameCodec.HeaderSize);

        // one byte every 100 ms would need ~6 s: the 500 ms read deadline closes the connection first
        var clock = Stopwatch.StartNew();
        var drip = Record.ExceptionAsync(() => client.SendSlowlyAsync(frame, 1, TimeSpan.FromMilliseconds(100)));
        var closed = await client.WaitForServerCloseAsync(Wait);
        clock.Stop();
        await drip;

        Assert.True(closed);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(3), $"closed after {clock.Elapsed}");
        Assert.Empty(server.Handler.Calls);
    }

    [Fact]
    public async Task PartialFrame_ClosedWithinDeadline()
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();

        await client.SendLengthHeaderAsync(100);
        await client.SendRawAsync(new byte[10]);

        Assert.True(await client.WaitForServerCloseAsync(Wait));
        Assert.Empty(server.Handler.Calls);
    }

    [Fact]
    public async Task SilentClient_ClosedWithinDeadline()
    {
        await using var server = await TestPipeServer.StartAsync();
        await using var client = await server.ConnectAsync();

        Assert.True(await client.WaitForServerCloseAsync(Wait));
        Assert.Empty(server.Handler.Calls);
    }

    [Fact]
    public async Task HandlerExceedsDeadline_ClientGetsTimeout()
    {
        await using var server = await TestPipeServer.StartAsync();
        server.Handler.Gate = new TaskCompletionSource().Task;

        var response = await server.CallAsync<NoData>(TestPipeServer.Request(IpcOperation.GetStatus));

        Assert.False(response.Ok);
        Assert.Equal(IpcErrorCode.Timeout, response.Error!.Code);
        Assert.Equal(1, server.Handler.CancelledCalls);
    }

    [Fact]
    public async Task ClientNeverReads_ServerFreesSession()
    {
        // The stuck session holds its slot for about one IoTimeout. The 500 ms default left too little room for the BUSY call on
        // a loaded CI runner (parallel test assemblies): the slot was already free, the call was served and the test broke. A
        // long deadline keeps the slot held through the BUSY check; only the release wait gets longer.
        var ioTimeout = TimeSpan.FromSeconds(5);
        await using var server = await TestPipeServer.StartAsync(maxSessionsPerSid: 1, ioTimeout: ioTimeout);
        await using var stuck = await server.ConnectAsync();
        await stuck.SendRequestAsync(TestPipeServer.Request(IpcOperation.GetStatus));
        await server.Handler.WaitForCallsAsync(1, Wait);

        // the stuck session holds the only per-SID slot: BUSY until its EOF wait hits the deadline
        var busy = await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus));
        Assert.False(busy.Ok, "the stuck session was released before BUSY could be observed");
        Assert.Equal(IpcErrorCode.Busy, busy.Error!.Code);

        var served = false;
        var release = Stopwatch.StartNew();
        while (!served && release.Elapsed < ioTimeout + TimeSpan.FromSeconds(10))
        {
            await Task.Delay(250, TestContext.Current.CancellationToken);
            served = (await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus))).Ok;
        }

        Assert.True(served, "the session of the client that never reads was not released");
    }
}
