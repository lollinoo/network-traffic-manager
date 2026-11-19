using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Service.Hosting;
using Ntm.Service.Ipc;
using Ntm.Service.Tests.Builders;

namespace Ntm.Service.Tests.Hosting;

// M4 acceptance: the real host, in-process, in console mode with the SPEC 9.1 inert policy, answers GetStatus over a named pipe.
// Real read-only Windows adapters (network inventory, probes, registry reads); never the production pipe name; the route table is
// never written because console mode always wires the refusing writer.
[Trait("Category", "Integration")]
public sealed class ConsoleHostEndToEndTests : IDisposable
{
    private static readonly TimeSpan ReadyTimeout = TimeSpan.FromSeconds(60);

    private readonly string _dataDir = Path.Combine(Path.GetTempPath(), "ntm-e2e-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dataDir))
        {
            Directory.Delete(_dataDir, recursive: true);
        }
    }

    [Fact]
    public async Task ConsoleHost_InertPolicy_GetStatusOverPipe_MonitoringDiagnosticsOnlyNoApproval()
    {
        var ct = TestContext.Current.CancellationToken;
        Directory.CreateDirectory(_dataDir);
        await File.WriteAllBytesAsync(Path.Combine(_dataDir, "policy.json"), PolicyJsonBuilder.Inert(), ct);
        var pipeName = "CompanyX.NetworkTrafficManager.Test." + Guid.NewGuid().ToString("N");
        string[] args = ["--console", "--data-dir", _dataDir];
        var command = ServiceCommandLine.Parse(args, out var error);
        Assert.Null(error);
        Assert.NotNull(command);

        using var host = Program.BuildHost(command, args, new PipeServerOptions { PipeName = pipeName });
        await host.StartAsync(ct);
        try
        {
            var status = await WaitForStatusAsync(pipeName, ct);

            Assert.Equal(ServiceState.Monitoring, status.ServiceState);
            Assert.Equal(OperatingMode.DiagnosticsOnly, status.Mode);
            Assert.Equal(NtmStatusCode.NoApproval, status.Code);
            Assert.Equal(1, status.PolicyRevision);
        }
        finally
        {
            var stopwatch = Stopwatch.StartNew();
            using var stop = new CancellationTokenSource(new ServiceOptions().ShutdownTimeout);
            await host.StopAsync(stop.Token);
            Assert.True(stopwatch.Elapsed < new ServiceOptions().ShutdownTimeout, "The host must stop within the shutdown timeout.");
        }
    }

    [Fact]
    public async Task ConsoleHost_NoPolicyFile_AnswersStatusAndCreatesDataDirectories()
    {
        var ct = TestContext.Current.CancellationToken;
        Directory.CreateDirectory(_dataDir);
        var pipeName = "CompanyX.NetworkTrafficManager.Test." + Guid.NewGuid().ToString("N");
        string[] args = ["--console", "--data-dir", _dataDir];
        var command = ServiceCommandLine.Parse(args, out _);
        Assert.NotNull(command);

        using var host = Program.BuildHost(command, args, new PipeServerOptions { PipeName = pipeName });
        await host.StartAsync(ct);
        try
        {
            var status = await WaitForStatusAsync(pipeName, ct);

            Assert.Equal(ServiceState.Monitoring, status.ServiceState);
            Assert.Equal(OperatingMode.DiagnosticsOnly, status.Mode);
            Assert.Null(status.PolicyRevision);
        }
        finally
        {
            using var stop = new CancellationTokenSource(new ServiceOptions().ShutdownTimeout);
            await host.StopAsync(stop.Token);
        }

        // Console mode creates its own state and logs directories under --data-dir.
        Assert.True(Directory.Exists(Path.Combine(_dataDir, "state")));
        Assert.True(Directory.Exists(Path.Combine(_dataDir, "logs")));
    }

    // The service answers Unavailable (or the pipe does not exist yet) until its first evaluation has published a status.
    private static async Task<StatusDto> WaitForStatusAsync(string pipeName, CancellationToken ct)
    {
        var deadline = Stopwatch.StartNew();
        while (true)
        {
            try
            {
                var response = await GetStatusAsync(pipeName, ct);
                if (response.Ok && response.Data is { ServiceState: not ServiceState.Starting } status)
                {
                    return status;
                }
            }
            catch (Exception ex) when (ex is TimeoutException or IOException)
            {
                // The listener is not up yet.
            }

            Assert.True(deadline.Elapsed < ReadyTimeout, "The service did not report a status in time.");
            await Task.Delay(TimeSpan.FromMilliseconds(250), ct);
        }
    }

    // Minimal raw client: one connection, one request frame, one response frame.
    private static async Task<IpcResponse<StatusDto>> GetStatusAsync(string pipeName, CancellationToken ct)
    {
        await using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        await pipe.ConnectAsync(1000, ct);

        var request = new IpcRequest { Version = IpcProtocol.Version, RequestId = "m4-end-to-end", Operation = IpcOperation.GetStatus };
        await IpcFrameCodec.WriteFrameAsync(pipe, IpcJson.SerializeRequest(request), IpcProtocol.MaxRequestBytes, ct);
        var payload = await IpcFrameCodec.ReadFrameAsync(pipe, IpcProtocol.MaxResponseBytes, ct)
            ?? throw new EndOfStreamException("The service closed the pipe without answering.");
        return IpcJson.DeserializeResponse<StatusDto>(payload);
    }
}
