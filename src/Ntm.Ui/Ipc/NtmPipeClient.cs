using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using Ntm.Contracts;
using Ntm.Contracts.Dto;

namespace Ntm.Ui.Ipc;

// One connection per call: connect, verify the server, write one frame, read one frame, dispose.
public sealed class NtmPipeClient : INtmServiceClient
{
    private readonly string _pipeName;
    private readonly IServerAuthenticityVerifier _verifier;
    private readonly TimeSpan _connectTimeout;
    private readonly TimeSpan _callTimeout;
    private readonly IServiceAvailabilityProbe? _availability;

    public NtmPipeClient()
        : this(
            IpcProtocol.PipeName,
            new ScmServerAuthenticityVerifier(),
            IpcProtocol.Timeout,
            IpcProtocol.Timeout * 2,
            new ScmServiceAvailabilityProbe(IpcProtocol.ServiceName))
    {
    }

    internal NtmPipeClient(string pipeName, IServerAuthenticityVerifier verifier, TimeSpan connectTimeout, TimeSpan callTimeout)
        : this(pipeName, verifier, connectTimeout, callTimeout, null)
    {
    }

    // availability: asked before connecting so a missing or stopped service fails at once; null skips the check
    internal NtmPipeClient(
        string pipeName,
        IServerAuthenticityVerifier verifier,
        TimeSpan connectTimeout,
        TimeSpan callTimeout,
        IServiceAvailabilityProbe? availability)
    {
        _pipeName = pipeName;
        _verifier = verifier;
        _connectTimeout = connectTimeout;
        _callTimeout = callTimeout;
        _availability = availability;
    }

    public Task<StatusDto> GetStatusAsync(CancellationToken ct) =>
        CallAsync<StatusDto>(NewRequest(IpcOperation.GetStatus), ct);

    public Task<SnapshotSummaryDto> GetSnapshotSummaryAsync(CancellationToken ct) =>
        CallAsync<SnapshotSummaryDto>(NewRequest(IpcOperation.GetSnapshotSummary), ct);

    public Task<DiagnosticsRunAcceptedDto> RunApprovedDiagnosticsAsync(IReadOnlyList<string>? probeIds, CancellationToken ct) =>
        CallAsync<DiagnosticsRunAcceptedDto>(NewRequest(IpcOperation.RunApprovedDiagnostics) with { ProbeIds = probeIds }, ct);

    public Task<EventsPageDto> GetRecentEventsAsync(long? cursor, int pageSize, CancellationToken ct) =>
        CallAsync<EventsPageDto>(NewRequest(IpcOperation.GetRecentEvents) with { Cursor = cursor, PageSize = pageSize }, ct);

    public Task<DiagnosticReportDto> ExportDiagnosticReportAsync(CancellationToken ct) =>
        CallAsync<DiagnosticReportDto>(NewRequest(IpcOperation.ExportDiagnosticReport), ct);

    private static IpcRequest NewRequest(IpcOperation operation) => new()
    {
        Version = IpcProtocol.Version,
        RequestId = Guid.NewGuid().ToString("N"),
        Operation = operation,
    };

    private static NtmServiceException Mismatch(Exception? inner = null) =>
        new(NtmClientFailure.ProtocolMismatch, inner: inner);

    private async Task<TData> CallAsync<TData>(IpcRequest request, CancellationToken ct)
        where TData : class
    {
        // fail fast with the code the server would answer; nothing is connected or sent
        if (IpcRequestValidator.Validate(request) is { } invalid)
        {
            throw new NtmServiceException(NtmClientFailure.ServerError, invalid);
        }

        // no pipe exists without a running service: do not spend the connect budget on one that cannot answer
        switch (_availability?.Query())
        {
            case ServiceAvailability.NotInstalled:
                throw new NtmServiceException(NtmClientFailure.NotInstalled);
            case ServiceAvailability.NotRunning:
                throw new NtmServiceException(NtmClientFailure.NotRunning);
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(_callTimeout);
        try
        {
            // server name "." and Identification level are fixed: a squatting server can never impersonate the user
            await using var pipe = new NamedPipeClientStream(
                ".", _pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            await ConnectAsync(pipe, deadline.Token).ConfigureAwait(false);

            // before any byte is written
            switch (_verifier.Verify(pipe))
            {
                case AuthenticityVerdict.Authentic:
                    break;
                case AuthenticityVerdict.NotInstalled:
                    throw new NtmServiceException(NtmClientFailure.NotInstalled);
                case AuthenticityVerdict.NotRunning:
                    throw new NtmServiceException(NtmClientFailure.NotRunning);
                default:
                    throw new NtmServiceException(NtmClientFailure.NotAuthentic);
            }

            var payload = await ExchangeAsync(pipe, IpcJson.SerializeRequest(request), deadline.Token).ConfigureAwait(false);
            return Interpret<TData>(payload, request.RequestId);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new NtmServiceException(NtmClientFailure.Timeout);
        }
    }

    private async Task ConnectAsync(NamedPipeClientStream pipe, CancellationToken ct)
    {
        try
        {
            await pipe.ConnectAsync(_connectTimeout, ct).ConfigureAwait(false);
        }
        catch (TimeoutException ex)
        {
            throw new NtmServiceException(NtmClientFailure.NotRunning, inner: ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            // the pipe exists but its DACL refuses us: not the service pipe we expect
            throw new NtmServiceException(NtmClientFailure.NotAuthentic, inner: ex);
        }
        catch (IOException ex)
        {
            throw new NtmServiceException(NtmClientFailure.NotRunning, inner: ex);
        }
    }

    private static async Task<byte[]> ExchangeAsync(NamedPipeClientStream pipe, byte[] request, CancellationToken ct)
    {
        try
        {
            await IpcFrameCodec.WriteFrameAsync(pipe, request, IpcProtocol.MaxRequestBytes, ct).ConfigureAwait(false);
            return await IpcFrameCodec.ReadFrameAsync(pipe, IpcProtocol.MaxResponseBytes, ct).ConfigureAwait(false)
                ?? throw Mismatch();
        }
        catch (Exception ex) when (ex is IOException or IpcFrameException or ObjectDisposedException)
        {
            throw Mismatch(ex);
        }
    }

    private static TData Interpret<TData>(byte[] payload, string requestId)
        where TData : class
    {
        IpcResponse<TData> response;
        try
        {
            response = IpcJson.DeserializeResponse<TData>(payload);
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException)
        {
            throw Mismatch(ex);
        }

        // requestId may be absent only on an error response
        var idOk = response.RequestId == requestId || (!response.Ok && response.RequestId is null);
        if (response.Version != IpcProtocol.Version || !idOk)
        {
            throw Mismatch();
        }

        // exactly one of data / error, matching ok
        if (response.Ok)
        {
            return response is { Data: { } data, Error: null } ? data : throw Mismatch();
        }

        if (response is not { Data: null, Error: { } error })
        {
            throw Mismatch();
        }

        TimeSpan? retryAfter = error.RetryAfterMs is { } ms ? TimeSpan.FromMilliseconds(ms) : null;
        var failure = error.Code == IpcErrorCode.Busy ? NtmClientFailure.Busy : NtmClientFailure.ServerError;
        throw new NtmServiceException(failure, error.Code, retryAfter);
    }
}

// What the SCM says about the service before any connect; Unknown (a failed query) leaves the decision to the connect and the verifier.
internal enum ServiceAvailability
{
    Unknown,
    NotInstalled,
    NotRunning,
    Running,
}

internal interface IServiceAvailabilityProbe
{
    ServiceAvailability Query();
}

// Query-only SCM access (SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS); it never starts, stops or changes the service.
internal sealed class ScmServiceAvailabilityProbe(string serviceName) : IServiceAvailabilityProbe
{
    public ServiceAvailability Query()
    {
        var scm = ClientNative.OpenSCManagerW(null, null, ClientNative.ScManagerConnect);
        if (scm == 0)
        {
            return ServiceAvailability.Unknown;
        }

        try
        {
            var service = ClientNative.OpenServiceW(scm, serviceName, ClientNative.ServiceQueryStatus);
            if (service == 0)
            {
                return Marshal.GetLastPInvokeError() == ClientNative.ErrorServiceDoesNotExist
                    ? ServiceAvailability.NotInstalled
                    : ServiceAvailability.Unknown;
            }

            try
            {
                if (!ClientNative.QueryServiceStatusEx(service, ClientNative.ScStatusProcessInfo, out var status, (uint)Marshal.SizeOf<ClientNative.ServiceStatusProcess>(), out _))
                {
                    return ServiceAvailability.Unknown;
                }

                return status.CurrentState == ClientNative.ServiceRunning ? ServiceAvailability.Running : ServiceAvailability.NotRunning;
            }
            finally
            {
                ClientNative.CloseServiceHandle(service);
            }
        }
        finally
        {
            ClientNative.CloseServiceHandle(scm);
        }
    }
}
