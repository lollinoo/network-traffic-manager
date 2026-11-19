using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Ipc.SecurityTests.TestSupport;
using Ntm.Service.Ipc;

namespace Ntm.Ipc.SecurityTests.Integration;

[Trait("Category", "Integration")]
public class SquattingTests
{
    private const int ErrorAccessDenied = 5;

    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(3);

    [Fact]
    public async Task SquattedName_ServerRefuses_AuditsListenerSquatted_NeverServes()
    {
        var name = $"CompanyX.NetworkTrafficManager.test.{Guid.NewGuid():N}";
        await using var squatter = new NamedPipeServerStream(name, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096);
        var squatterAccepts = squatter.WaitForConnectionAsync(TestContext.Current.CancellationToken);

        await using var server = await TestPipeServer.StartAsync(pipeName: name);

        var squatted = await server.Audit.WaitFor(IpcAuditKind.ListenerSquatted, Wait);
        Assert.Null(squatted.Code);
        Assert.Null(squatted.UserSid);

        // the server stopped listening and never fell back to a create without the first-instance flag
        await server.ExecuteTask!.WaitAsync(Wait, TestContext.Current.CancellationToken);
        Assert.True(server.ExecuteTask.IsCompletedSuccessfully);

        // a client reaches the squatter, never the service: the handler is not called
        await using var client = await server.ConnectAsync();
        await squatterAccepts.WaitAsync(Wait, TestContext.Current.CancellationToken);
        await client.SendRequestAsync(TestPipeServer.Request(IpcOperation.GetStatus));
        Assert.Empty(server.Handler.Calls);
    }

    [Fact]
    public async Task SecondServerSameName_Fails_FirstKeepsServing()
    {
        await using var first = await TestPipeServer.StartAsync();

        await using var second = await TestPipeServer.StartAsync(pipeName: first.PipeName);

        await second.Audit.WaitFor(IpcAuditKind.ListenerSquatted, Wait);
        Assert.DoesNotContain(first.Audit.Events, e => e.Kind == IpcAuditKind.ListenerSquatted);
        var response = await first.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus));
        Assert.True(response.Ok);
        Assert.Single(first.Handler.Calls);
        Assert.Empty(second.Handler.Calls);
    }

    // T14/T15: a local user fills every instance of the pipe and then lets them all go, hoping to find the name free.
    // The server always keeps an instance (the connected one stays open until its replacement exists), so the name is never free.
    [Fact]
    public async Task InstancesExhaustedThenReleased_NameIsNeverFree_SquatterNeverTakesIt()
    {
        await using var server = await TestPipeServer.StartAsync(ioTimeout: TimeSpan.FromSeconds(1), maxConcurrentSessions: 2, maxSessionsPerSid: 8);
        var holders = new List<RawPipeClient>();
        try
        {
            // 2 sessions + 2 spare instances is the hard ceiling of the pipe
            for (var i = 0; i < 8; i++)
            {
                try
                {
                    holders.Add(await RawPipeClient.ConnectAsync(server.PipeName, TimeSpan.FromMilliseconds(150)));
                }
                catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException)
                {
                    // no free instance
                }
            }

            Assert.Equal(4, holders.Count);

            // the instance that took the last slot is still answered (BUSY) while it keeps the name
            Assert.Equal(IpcErrorCode.Busy, (await holders[3].ReadResponseAsync<NoData>(Wait)).Error!.Code);

            // the user's side: release everything, then poll for the free name (the 1 s deadline also ends the silent sessions)
            foreach (var holder in holders)
            {
                await holder.DisposeAsync();
            }

            var squatted = false;
            for (var elapsed = Stopwatch.StartNew(); elapsed.Elapsed < TimeSpan.FromSeconds(3) && !squatted; await Task.Delay(5, TestContext.Current.CancellationToken))
            {
                squatted = TrySquat(server.PipeName);
            }

            Assert.False(squatted, "a squatter created the pipe name while the server was between instances");
        }
        finally
        {
            foreach (var holder in holders)
            {
                await holder.DisposeAsync();
            }
        }

        var response = await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus));
        Assert.True(response.Ok);
        Assert.DoesNotContain(server.Audit.Events, e => e.Kind == IpcAuditKind.ListenerSquatted);
    }

    // Any refusal of an instance because the name carries a foreign owner is a squat, not only the first create:
    // audited as ListenerSquatted, the server stops listening and never retries (never joins a foreign pipe).
    [Fact]
    public async Task ReplacementInstanceRefusedAsAccessDenied_AuditsSquat_StopsListening_NeverRetries()
    {
        var name = $"CompanyX.NetworkTrafficManager.test.{Guid.NewGuid():N}";
        var creates = 0;
        var audit = new RecordingAuditSink();
        var options = new PipeServerOptions { PipeName = name, IoTimeout = TimeSpan.FromMilliseconds(500) };
        using var server = new NamedPipeIpcServer(new FakeIpcRequestHandler(), audit, options, TimeProvider.System, args =>
        {
            if (Interlocked.Increment(ref creates) == 1)
            {
                return PipeNative.CreateInstance(args);
            }

            Marshal.SetLastPInvokeError(ErrorAccessDenied);
            return new SafePipeHandle();
        });
        await server.StartAsync(CancellationToken.None);
        try
        {
            await server.FirstInstanceSettled;

            // the listener accepts, then its replacement is refused
            await using var client = await RawPipeClient.ConnectAsync(name, Wait);
            await audit.WaitFor(IpcAuditKind.ListenerSquatted, Wait);
            await server.ExecuteTask!.WaitAsync(Wait, TestContext.Current.CancellationToken);

            Assert.Equal(2, creates);
            Assert.DoesNotContain(audit.Events, e => e.Kind == IpcAuditKind.ListenerFault);
        }
        finally
        {
            await server.StopAsync(CancellationToken.None);
        }
    }

    // a squatter's create: FILE_FLAG_FIRST_PIPE_INSTANCE succeeds only when no instance of the name exists
    private static bool TrySquat(string name)
    {
        try
        {
            using var squatter = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
