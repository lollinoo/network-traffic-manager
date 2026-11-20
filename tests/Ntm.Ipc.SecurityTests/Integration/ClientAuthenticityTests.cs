using System.IO.Pipes;
using Ntm.Ipc.SecurityTests.TestSupport;
using Ntm.Ui.Ipc;

namespace Ntm.Ipc.SecurityTests.Integration;

// M5 / FR-11 / T14: the production client trusts a pipe server only after the SCM-based check, before any byte is sent.
// These servers run in this process in session != 0 context of an interactive user, never as the installed service.
[Trait("Category", "Integration")]
public sealed class ClientAuthenticityTests
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);

    private static string NewPipeName() => $"CompanyX.NetworkTrafficManager.test.{Guid.NewGuid():N}";

    private static bool IsRejection(NtmClientFailure failure) =>
        failure is NtmClientFailure.NotAuthentic or NtmClientFailure.NotInstalled or NtmClientFailure.NotRunning;

    [Fact]
    public async Task ProductionVerifier_AgainstTestPipeServer_RejectsBeforeAnyRequestReachesTheHandler()
    {
        await using var server = await TestPipeServer.StartAsync();
        var client = new NtmPipeClient(server.PipeName, new ScmServerAuthenticityVerifier(), Wait, Wait);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(TestContext.Current.CancellationToken));

        Assert.True(IsRejection(ex.Failure), $"unexpected failure {ex.Failure}");
        Assert.Null(ex.ServerError);
        // the server never read a request: the handler was not called and nothing was audited
        await Task.Delay(300, TestContext.Current.CancellationToken);
        Assert.Empty(server.Handler.Calls);
        Assert.Empty(server.Audit.Events);
    }

    [Fact]
    public async Task ProductionVerifier_AllFiveOperations_AreRejectedWithoutReachingTheHandler()
    {
        await using var server = await TestPipeServer.StartAsync();
        var client = new NtmPipeClient(server.PipeName, new ScmServerAuthenticityVerifier(), Wait, Wait);
        var ct = TestContext.Current.CancellationToken;

        var failures = new[]
        {
            (await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(ct))).Failure,
            (await Assert.ThrowsAsync<NtmServiceException>(() => client.GetSnapshotSummaryAsync(ct))).Failure,
            (await Assert.ThrowsAsync<NtmServiceException>(() => client.RunApprovedDiagnosticsAsync(null, ct))).Failure,
            (await Assert.ThrowsAsync<NtmServiceException>(() => client.GetRecentEventsAsync(null, 10, ct))).Failure,
            (await Assert.ThrowsAsync<NtmServiceException>(() => client.ExportDiagnosticReportAsync(ct))).Failure,
        };

        Assert.All(failures, f => Assert.True(IsRejection(f), $"unexpected failure {f}"));
        await Task.Delay(300, ct);
        Assert.Empty(server.Handler.Calls);
    }

    [Fact]
    public async Task InProcessVerifier_AgainstTestPipeServer_Accepts()
    {
        await using var server = await TestPipeServer.StartAsync();
        var client = new NtmPipeClient(server.PipeName, new InProcessServerVerifier(), Wait, Wait);

        var status = await client.GetStatusAsync(TestContext.Current.CancellationToken);

        Assert.Equal(server.Handler.Status.Code, status.Code);
        Assert.Single(server.Handler.Calls);
    }

    [Fact]
    public async Task ProductionVerifier_RawSquattingServerOwnedByCurrentUser_RejectedBeforeAnyWrite()
    {
        var name = NewPipeName();
        await using var squatter = new NamedPipeServerStream(
            name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var ct = TestContext.Current.CancellationToken;
        var connected = squatter.WaitForConnectionAsync(ct);
        var client = new NtmPipeClient(name, new ScmServerAuthenticityVerifier(), Wait, Wait);

        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => client.GetStatusAsync(ct));
        await connected.WaitAsync(Wait, ct);

        Assert.True(IsRejection(ex.Failure), $"unexpected failure {ex.Failure}");
        // the client closed without writing: the squatter reads end-of-stream and no byte
        var buffer = new byte[256];
        var read = await squatter.ReadAsync(buffer, ct).AsTask().WaitAsync(Wait, ct);
        Assert.Equal(0, read);
    }

    [Fact]
    public async Task InProcessVerifier_RawSquattingServerInThisProcess_IsAcceptedOnlyByTheTestPolicy()
    {
        // control for the test above: the test-only policy trusts this process, so the request IS written
        var name = NewPipeName();
        await using var squatter = new NamedPipeServerStream(
            name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var ct = TestContext.Current.CancellationToken;
        var connected = squatter.WaitForConnectionAsync(ct);
        var client = new NtmPipeClient(name, new InProcessServerVerifier(), TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(2));

        var call = client.GetStatusAsync(ct);
        await connected.WaitAsync(Wait, ct);
        var buffer = new byte[256];
        var read = await squatter.ReadAsync(buffer, ct).AsTask().WaitAsync(Wait, ct);

        // the squatter never answers, so the call ends in a timeout, but only after bytes were sent
        Assert.True(read > 0);
        var ex = await Assert.ThrowsAsync<NtmServiceException>(() => call);
        Assert.Equal(NtmClientFailure.Timeout, ex.Failure);
    }
}
