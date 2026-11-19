using System.Security.Principal;
using Ntm.Contracts;
using Ntm.Service.Ipc;

namespace Ntm.Ipc.SecurityTests.TestSupport;

// Hosts the production NamedPipeIpcServer on CompanyX.NetworkTrafficManager.test.<guid> (never the production pipe name)
// with a fake handler and a recording audit sink. StartAsync returns once the first pipe instance exists or its creation was
// refused, so a squatted name is already audited when it returns.
internal sealed class TestPipeServer : IAsyncDisposable
{
    private readonly NamedPipeIpcServer _server;
    private bool _stopped;

    private TestPipeServer(NamedPipeIpcServer server, string pipeName, FakeIpcRequestHandler handler, RecordingAuditSink audit)
    {
        _server = server;
        PipeName = pipeName;
        Handler = handler;
        Audit = audit;
    }

    public string PipeName { get; }

    public FakeIpcRequestHandler Handler { get; }

    public RecordingAuditSink Audit { get; }

    // completes when the server stops listening (squatted name) or is stopped
    public Task? ExecuteTask => _server.ExecuteTask;

    public static async Task<TestPipeServer> StartAsync(
        FakeIpcRequestHandler? handler = null,
        TimeProvider? time = null,
        TimeSpan? ioTimeout = null,
        int maxConcurrentSessions = 8,
        int maxSessionsPerSid = 2,
        IReadOnlyList<SecurityIdentifier>? policyAdminSids = null,
        string? pipeName = null)
    {
        var name = pipeName ?? $"CompanyX.NetworkTrafficManager.test.{Guid.NewGuid():N}";
        var fake = handler ?? new FakeIpcRequestHandler();
        var audit = new RecordingAuditSink();
        var options = new PipeServerOptions
        {
            PipeName = name,
            IoTimeout = ioTimeout ?? TimeSpan.FromMilliseconds(500),
            MaxConcurrentSessions = maxConcurrentSessions,
            MaxSessionsPerSid = maxSessionsPerSid,
            PolicyAdminSids = policyAdminSids ?? new PipeServerOptions().PolicyAdminSids,
        };
        var server = new NamedPipeIpcServer(fake, audit, options, time ?? TimeProvider.System);
        await server.StartAsync(CancellationToken.None).ConfigureAwait(false);
        await server.FirstInstanceSettled.ConfigureAwait(false);
        return new TestPipeServer(server, name, fake, audit);
    }

    public static IpcRequest Request(IpcOperation operation, string requestId = "req-1") => new()
    {
        Version = IpcProtocol.Version,
        RequestId = requestId,
        Operation = operation,
    };

    // Upper bounds only (a failing server still fails the test); generous for slow CI runners.
    public Task<RawPipeClient> ConnectAsync() => RawPipeClient.ConnectAsync(PipeName, TimeSpan.FromSeconds(10));

    // one request on its own connection; the client is closed before returning, which releases the server session
    public async Task<IpcResponse<TData>> CallAsync<TData>(IpcRequest request)
        where TData : class
    {
        await using var client = await ConnectAsync().ConfigureAwait(false);
        return await client.SendAsync<TData>(request, TimeSpan.FromSeconds(10)).ConfigureAwait(false);
    }

    public async Task StopAsync()
    {
        if (!_stopped)
        {
            _stopped = true;
            await _server.StopAsync(CancellationToken.None).ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
        _server.Dispose();
    }
}
