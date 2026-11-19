using System.IO.Pipes;
using System.Security.Principal;
using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Ipc.SecurityTests.TestSupport;

namespace Ntm.Ipc.SecurityTests.Integration;

[Trait("Category", "Integration")]
public class RemoteRejectionTests
{
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(3);

    // T15: a remote (SMB) client is rejected, a local one is served. The positive control proves that SMB loopback to a
    // pipe without PIPE_REJECT_REMOTE_CLIENTS works on this machine; if it does not, the negative result would prove nothing.
    [Fact]
    public async Task RemoteClient_ViaSmbLoopback_Denied_LocalAllowed()
    {
        await AssertSmbLoopbackWorksOnPlainPipeOrSkipAsync();
        await using var server = await TestPipeServer.StartAsync();

        await using var remote = new NamedPipeClientStream("localhost", server.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        var ex = await Record.ExceptionAsync(() => remote.ConnectAsync((int)ConnectTimeout.TotalMilliseconds, TestContext.Current.CancellationToken));

        Assert.True(ex is UnauthorizedAccessException or IOException or TimeoutException, $"unexpected outcome: {ex?.GetType().Name ?? "connected"}");
        Assert.False(remote.IsConnected);
        Assert.Empty(server.Handler.Calls);

        // the rejected attempt consumed nothing: the local listener still serves
        var local = await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus));
        Assert.True(local.Ok);
        Assert.Single(server.Handler.Calls);
    }

    private static async Task AssertSmbLoopbackWorksOnPlainPipeOrSkipAsync()
    {
        var name = $"CompanyX.NetworkTrafficManager.test.{Guid.NewGuid():N}";
        await using var plain = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var accept = plain.WaitForConnectionAsync(TestContext.Current.CancellationToken);
        await using var client = new NamedPipeClientStream("localhost", name, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        var ex = await Record.ExceptionAsync(() => client.ConnectAsync((int)ConnectTimeout.TotalMilliseconds, TestContext.Current.CancellationToken));
        if (ex is not null)
        {
            Assert.Skip($"SMB loopback to a plain pipe is unavailable on this machine ({ex.GetType().Name}); remote rejection cannot be demonstrated.");
        }

        await accept.WaitAsync(ConnectTimeout, TestContext.Current.CancellationToken);
    }
}
