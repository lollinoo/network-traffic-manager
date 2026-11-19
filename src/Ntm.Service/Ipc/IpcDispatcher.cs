using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using Ntm.Contracts;

namespace Ntm.Service.Ipc;

// Request pipeline between the frame codec and the typed handler. Always returns a response payload;
// nothing a client sends can make it throw, and no exception text ever reaches the wire.
internal sealed class IpcDispatcher(IIpcRequestHandler handler, IpcRateLimiter limiter, IIpcAuditSink audit)
{
    public async ValueTask<byte[]> DispatchAsync(ReadOnlyMemory<byte> requestUtf8, IpcCaller caller, CancellationToken ct)
    {
        IpcRequest request;
        try
        {
            request = IpcJson.DeserializeRequest(requestUtf8.Span);
        }
        catch (JsonException)
        {
            return Reject(null, null, IpcErrorCode.BadRequest, caller);
        }

        // the id is echoed only when it passes the validator
        var requestId = IpcRequestValidator.IsValidRequestId(request.RequestId) ? request.RequestId : null;
        var operation = request.Operation != IpcOperation.Unknown && Enum.IsDefined(request.Operation)
            ? request.Operation
            : (IpcOperation?)null;

        if (IpcRequestValidator.Validate(request) is { } invalid)
        {
            return Reject(requestId, operation, invalid, caller);
        }

        if (limiter.TryAcquireRequest(caller.UserSid) is { } burstWait)
        {
            return Throttle(requestId, operation, burstWait, caller);
        }

        if (request.Operation == IpcOperation.ReloadPolicy && !caller.IsPolicyAdmin)
        {
            audit.Record(new IpcAuditEvent(IpcAuditKind.AccessDenied, IpcErrorCode.AccessDenied, operation, caller.UserSid, caller.SessionId, caller.ClientProcessIdForAudit));
            return Error(requestId, IpcErrorCode.AccessDenied, null);
        }

        if (limiter.TryAcquireOperation(caller.UserSid, request.Operation) is { } operationWait)
        {
            return Throttle(requestId, operation, operationWait, caller);
        }

        return await InvokeAsync(request, requestId, caller, ct).ConfigureAwait(false);
    }

    [SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "Any handler fault must become INTERNAL_ERROR; the client never sees exception text.")]
    private async ValueTask<byte[]> InvokeAsync(IpcRequest request, string? requestId, IpcCaller caller, CancellationToken ct)
    {
        try
        {
            return request.Operation switch
            {
                IpcOperation.GetStatus => Success(requestId, await handler.GetStatusAsync(caller, ct).ConfigureAwait(false)),
                IpcOperation.GetSnapshotSummary => Success(requestId, await handler.GetSnapshotSummaryAsync(caller, ct).ConfigureAwait(false)),
                IpcOperation.RunApprovedDiagnostics => Success(requestId, await handler.RunApprovedDiagnosticsAsync(caller, request.ProbeIds, ct).ConfigureAwait(false)),
                IpcOperation.GetRecentEvents => Success(requestId, await handler.GetRecentEventsAsync(caller, request.Cursor, request.PageSize ?? IpcProtocol.DefaultPageSize, ct).ConfigureAwait(false)),
                IpcOperation.ExportDiagnosticReport => Success(requestId, await handler.ExportDiagnosticReportAsync(caller, ct).ConfigureAwait(false)),
                IpcOperation.ReloadPolicy => Success(requestId, await handler.ReloadPolicyAsync(caller, ct).ConfigureAwait(false)),
                _ => throw new InvalidOperationException(),
            };
        }
        catch (IpcRequestException ex)
        {
            return Error(requestId, ex.Code, ex.RetryAfter);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return Error(requestId, IpcErrorCode.Timeout, null);
        }
        catch (Exception)
        {
            // handler bug, undefined enum in a DTO, null data or a response over the cap
            audit.Record(new IpcAuditEvent(IpcAuditKind.HandlerFault, IpcErrorCode.InternalError, request.Operation, caller.UserSid, caller.SessionId, caller.ClientProcessIdForAudit));
            return Error(requestId, IpcErrorCode.InternalError, null);
        }
    }

    private static byte[] Success<TData>(string? requestId, TData data)
        where TData : class
    {
        ArgumentNullException.ThrowIfNull(data);
        var payload = IpcJson.SerializeResponse(new IpcResponse<TData> { Version = IpcProtocol.Version, RequestId = requestId, Ok = true, Data = data });
        return payload.Length > IpcProtocol.MaxResponseBytes ? throw new InvalidOperationException() : payload;
    }

    private static byte[] Error(string? requestId, IpcErrorCode code, TimeSpan? retryAfter) =>
        IpcJson.SerializeResponse(new IpcResponse<NoData>
        {
            Version = IpcProtocol.Version,
            RequestId = requestId,
            Ok = false,
            Error = new IpcError
            {
                Code = Enum.IsDefined(code) ? code : IpcErrorCode.InternalError,
                RetryAfterMs = retryAfter is { } wait ? (int)Math.Clamp(Math.Ceiling(wait.TotalMilliseconds), 0, int.MaxValue) : null,
            },
        });

    private byte[] Reject(string? requestId, IpcOperation? operation, IpcErrorCode code, IpcCaller caller)
    {
        audit.Record(new IpcAuditEvent(IpcAuditKind.BadRequest, code, operation, caller.UserSid, caller.SessionId, caller.ClientProcessIdForAudit));
        return Error(requestId, code, null);
    }

    private byte[] Throttle(string? requestId, IpcOperation? operation, TimeSpan retryAfter, IpcCaller caller)
    {
        audit.Record(new IpcAuditEvent(IpcAuditKind.RateLimited, IpcErrorCode.RateLimited, operation, caller.UserSid, caller.SessionId, caller.ClientProcessIdForAudit));
        return Error(requestId, IpcErrorCode.RateLimited, retryAfter);
    }
}
