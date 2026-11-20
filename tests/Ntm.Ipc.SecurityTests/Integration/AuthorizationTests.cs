using System.Security.Principal;
using System.Text;
using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Ipc.SecurityTests.TestSupport;
using Ntm.Service.Ipc;

namespace Ntm.Ipc.SecurityTests.Integration;

[Trait("Category", "Integration")]
public class AuthorizationTests
{
    private static readonly SecurityIdentifier LocalSystem = new(WellKnownSidType.LocalSystemSid, null);

    // FR-11, T14: with the default PolicyAdminSids (BUILTIN\Administrators) a non-elevated token, including the UAC-filtered
    // token of an administrator (deny-only Administrators SID), is not a policy admin.
    [Fact]
    public async Task ReloadPolicy_FilteredAdminToken_AccessDenied()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            Assert.Skip("This test process is elevated; the denial needs a non-elevated or UAC-filtered token.");
        }

        await using var server = await TestPipeServer.StartAsync();

        var response = await server.CallAsync<NoData>(TestPipeServer.Request(IpcOperation.ReloadPolicy));

        Assert.False(response.Ok);
        Assert.Equal(IpcErrorCode.AccessDenied, response.Error!.Code);
        Assert.Empty(server.Handler.Calls);
        var denied = Assert.Single(server.Audit.Events, e => e.Kind == IpcAuditKind.AccessDenied);
        Assert.Equal(IpcOperation.ReloadPolicy, denied.Operation);
        Assert.Equal(identity.User!.Value, denied.UserSid);
    }

    // The configured-group path: the SID of the current user stands in for the policy admin group.
    [Fact]
    public async Task ReloadPolicy_ConfiguredPolicyAdminSid_Allowed()
    {
        using var identity = WindowsIdentity.GetCurrent();
        await using var server = await TestPipeServer.StartAsync(policyAdminSids: [identity.User!]);

        var response = await server.CallAsync<ReloadPolicyResultDto>(TestPipeServer.Request(IpcOperation.ReloadPolicy));

        Assert.True(response.Ok);
        Assert.Equal(server.Handler.Reload.Accepted, response.Data!.Accepted);
        var call = Assert.Single(server.Handler.Calls);
        Assert.Equal(IpcOperation.ReloadPolicy, call.Operation);
        Assert.True(call.Caller.IsPolicyAdmin);
        Assert.DoesNotContain(server.Audit.Events, e => e.Kind == IpcAuditKind.AccessDenied);
    }

    [Fact]
    public async Task ReadOnlyOperations_NonAdmin_Allowed()
    {
        await using var server = await TestPipeServer.StartAsync(policyAdminSids: [LocalSystem]);

        Assert.True((await server.CallAsync<StatusDto>(TestPipeServer.Request(IpcOperation.GetStatus))).Ok);
        Assert.True((await server.CallAsync<SnapshotSummaryDto>(TestPipeServer.Request(IpcOperation.GetSnapshotSummary))).Ok);
        Assert.All(server.Handler.Calls, c => Assert.False(c.Caller.IsPolicyAdmin));
        Assert.Empty(server.Audit.Events);
    }

    // T14, T23: a client cannot claim a role in the payload; the member is rejected and nothing reaches the handler.
    [Fact]
    public async Task PayloadRoleClaim_Rejected_NeverElevates()
    {
        await using var server = await TestPipeServer.StartAsync(policyAdminSids: [LocalSystem]);
        await using var client = await server.ConnectAsync();

        await client.SendFrameAsync(Encoding.UTF8.GetBytes("{\"version\":1,\"requestId\":\"r1\",\"operation\":\"ReloadPolicy\",\"role\":\"admin\",\"isPolicyAdmin\":true}"));
        var response = await client.ReadResponseAsync<NoData>(TimeSpan.FromSeconds(3));

        Assert.Equal(IpcErrorCode.BadRequest, response.Error!.Code);
        Assert.Empty(server.Handler.Calls);
    }
}
