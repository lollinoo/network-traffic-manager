using System.Diagnostics;
using System.Security.Principal;
using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Ipc.SecurityTests.TestSupport;
using Ntm.Ui.Ipc;

namespace Ntm.Ipc.SecurityTests.Integration;

[Trait("Category", "Integration")]
public class CallerIdentityTests
{
    // T23: the caller comes from the client pipe token, never from the payload.
    [Fact]
    public async Task Caller_UserSidAndSession_FromToken_EqualCurrentUser()
    {
        using var identity = WindowsIdentity.GetCurrent();
        await using var server = await TestPipeServer.StartAsync();

        _ = await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus));

        var caller = Assert.Single(server.Handler.Calls).Caller;
        Assert.Equal(identity.User!.Value, caller.UserSid);
        using var self = Process.GetCurrentProcess();
        Assert.Equal(self.SessionId, caller.SessionId);
        Assert.NotEqual(0, caller.SessionId);
        Assert.Equal(Environment.ProcessId, caller.ClientProcessIdForAudit);
        Assert.Equal(new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator), caller.IsPolicyAdmin);
    }

    [Fact]
    public async Task Caller_EveryConnection_IsIdentifiedAgain()
    {
        await using var server = await TestPipeServer.StartAsync();

        _ = await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus));
        _ = await server.CallAsync<SnapshotSummaryDto>(TestPipeServer.Request(IpcOperation.GetSnapshotSummary));

        Assert.Equal(2, server.Handler.Calls.Count);
        Assert.Single(server.Handler.Calls.Select(c => c.Caller).Distinct());
    }

    // The UI client connects at Identification level only (a squatting server cannot impersonate the user) and the
    // server accepts that level and still identifies the caller.
    [Fact]
    public async Task NtmPipeClient_IdentificationLevel_ServerAcceptsAndIdentifiesCaller()
    {
        using var identity = WindowsIdentity.GetCurrent();
        await using var server = await TestPipeServer.StartAsync();
        var client = new NtmPipeClient(server.PipeName, new InProcessServerVerifier(), TimeSpan.FromSeconds(3), TimeSpan.FromSeconds(5));

        var status = await client.GetStatusAsync(CancellationToken.None);

        Assert.Equal(server.Handler.Status.ServiceState, status.ServiceState);
        Assert.Equal(identity.User!.Value, Assert.Single(server.Handler.Calls).Caller.UserSid);
    }
}
