using System.Diagnostics;
using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Ipc.SecurityTests.TestSupport;
using Ntm.Service.Ipc;

namespace Ntm.Ipc.SecurityTests.Integration;

[Trait("Category", "Integration")]
public class ConcurrencyTests
{
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(5);

    [Fact]
    public async Task SessionCap_ExtraClientGetsBusy_ListenerStillAvailable()
    {
        await using var server = await TestPipeServer.StartAsync(ioTimeout: Deadline, maxConcurrentSessions: 2, maxSessionsPerSid: 8);
        var holders = new List<RawPipeClient>();
        try
        {
            holders.Add(await server.ConnectAsync());
            holders.Add(await server.ConnectAsync());

            // the two holders send nothing and keep their sessions; a third client is answered BUSY once both are accepted
            IpcErrorCode? code = null;
            for (var attempt = 0; attempt < 8 && code != IpcErrorCode.Busy; attempt++)
            {
                await Task.Delay(100, TestContext.Current.CancellationToken);
                await using var third = await server.ConnectAsync();
                try
                {
                    code = (await third.ReadResponseAsync<NoData>(TimeSpan.FromMilliseconds(300))).Error?.Code;
                }
                catch (OperationCanceledException)
                {
                    // not accepted as a session yet: no answer
                }
            }

            Assert.Equal(IpcErrorCode.Busy, code);
            Assert.Contains(server.Audit.Events, e => e.Kind == IpcAuditKind.RateLimited && e.Code == IpcErrorCode.Busy);
            Assert.Empty(server.Handler.Calls);
        }
        finally
        {
            foreach (var holder in holders)
            {
                await holder.DisposeAsync();
            }
        }

        // the holders are gone: the pipe name is still served
        var served = false;
        for (var attempt = 0; attempt < 30 && !served; attempt++)
        {
            await Task.Delay(100, TestContext.Current.CancellationToken);
            served = (await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus))).Ok;
        }

        Assert.True(served);
    }

    [Fact]
    public async Task SessionCapPerSid_ThirdConcurrentSession_Busy()
    {
        await using var server = await TestPipeServer.StartAsync(ioTimeout: Deadline, maxConcurrentSessions: 8, maxSessionsPerSid: 2);
        server.Handler.Gate = new TaskCompletionSource().Task;
        await using var a = await server.ConnectAsync();
        await using var b = await server.ConnectAsync();
        await a.SendRequestAsync(TestPipeServer.Request(IpcOperation.GetStatus, "a"));
        await b.SendRequestAsync(TestPipeServer.Request(IpcOperation.GetStatus, "b"));
        await server.Handler.WaitForCallsAsync(2, TimeSpan.FromSeconds(3));

        // both sessions of this SID are blocked in the handler
        var third = await server.CallAsync<NoData>(TestPipeServer.Request(IpcOperation.GetStatus, "c"));

        Assert.Equal(IpcErrorCode.Busy, third.Error!.Code);
        Assert.Equal(2, server.Handler.Calls.Count);
    }

    // The last instance of the name stays open (kept for a replacement that the instance cap blocks); stopping must release it.
    [Fact]
    public async Task Stop_WhileInstanceCapBlocksTheReplacement_DrainsWithinDeadline()
    {
        await using var server = await TestPipeServer.StartAsync(ioTimeout: Deadline, maxConcurrentSessions: 2, maxSessionsPerSid: 8);
        var holders = new List<RawPipeClient>();
        try
        {
            // 2 sessions + 2 spare instances is the hard ceiling of the pipe: all four are held open and silent
            for (var i = 0; i < 4; i++)
            {
                holders.Add(await server.ConnectAsync());
            }

            var stopping = Stopwatch.StartNew();
            await server.StopAsync();
            stopping.Stop();

            Assert.True(stopping.Elapsed < TimeSpan.FromSeconds(3), $"stop took {stopping.Elapsed}");
            foreach (var holder in holders)
            {
                Assert.True(await holder.WaitForServerCloseAsync(TimeSpan.FromSeconds(3)));
            }
        }
        finally
        {
            foreach (var holder in holders)
            {
                await holder.DisposeAsync();
            }
        }
    }

    [Fact]
    public async Task Stop_CancelsAndDrainsWithinDeadline()
    {
        await using var server = await TestPipeServer.StartAsync(ioTimeout: Deadline);
        await using var silent = await server.ConnectAsync();
        await using var inHandler = await server.ConnectAsync();
        server.Handler.Gate = new TaskCompletionSource().Task;
        await inHandler.SendRequestAsync(TestPipeServer.Request(IpcOperation.GetStatus));
        await server.Handler.WaitForCallsAsync(1, TimeSpan.FromSeconds(3));

        var stopping = Stopwatch.StartNew();
        await server.StopAsync();
        stopping.Stop();

        // cancellation, not the 5 s deadlines, ended the sessions
        Assert.True(stopping.Elapsed < TimeSpan.FromSeconds(3), $"stop took {stopping.Elapsed}");
        Assert.True(await silent.WaitForServerCloseAsync(TimeSpan.FromSeconds(3)));
        Assert.True(await inHandler.WaitForServerCloseAsync(TimeSpan.FromSeconds(3)));
    }
}
