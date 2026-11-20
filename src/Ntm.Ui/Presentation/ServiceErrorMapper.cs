using System.Globalization;
using Ntm.Contracts;
using Ntm.Ui.Ipc;

namespace Ntm.Ui.Presentation;

// The only file outside Ntm.Ui.Ipc that knows NtmServiceException. Exception text is never shown.
public static class ServiceErrorMapper
{
    public static StatusMessage Map(Exception ex)
    {
        ArgumentNullException.ThrowIfNull(ex);

        if (ex is not NtmServiceException service)
        {
            return MessageCatalog.Unexpected();
        }

        return service.Failure switch
        {
            NtmClientFailure.NotInstalled => MessageCatalog.For("CLIENT_NOT_INSTALLED"),
            NtmClientFailure.NotRunning => MessageCatalog.For("CLIENT_NOT_RUNNING"),
            NtmClientFailure.NotAuthentic => MessageCatalog.For("CLIENT_NOT_AUTHENTIC"),
            NtmClientFailure.Timeout => MessageCatalog.For("CLIENT_TIMEOUT"),
            NtmClientFailure.Busy => Busy(service.RetryAfter),
            NtmClientFailure.ProtocolMismatch => MessageCatalog.For("CLIENT_PROTOCOL_MISMATCH"),
            NtmClientFailure.ServerError => MessageCatalog.For(ServerCode(service.ServerError)),
            _ => MessageCatalog.Unexpected(),
        };
    }

    private static StatusMessage Busy(TimeSpan? retryAfter)
    {
        if (retryAfter is not { } wait || wait <= TimeSpan.Zero)
        {
            return MessageCatalog.For("CLIENT_BUSY");
        }

        var seconds = Math.Ceiling(wait.TotalSeconds).ToString("0", CultureInfo.InvariantCulture);
        return MessageCatalog.For("CLIENT_BUSY_RETRY", seconds);
    }

    // wire names of IpcErrorCode; an absent or undefined code falls back to the generic server error
    private static string ServerCode(IpcErrorCode? error) => error switch
    {
        IpcErrorCode.BadRequest => "BAD_REQUEST",
        IpcErrorCode.UnsupportedVersion => "UNSUPPORTED_VERSION",
        IpcErrorCode.UnknownOperation => "UNKNOWN_OPERATION",
        IpcErrorCode.RequestTooLarge => "REQUEST_TOO_LARGE",
        IpcErrorCode.AccessDenied => "ACCESS_DENIED",
        IpcErrorCode.RateLimited => "RATE_LIMITED",
        IpcErrorCode.Busy => "BUSY",
        IpcErrorCode.Timeout => "TIMEOUT",
        IpcErrorCode.Unavailable => "UNAVAILABLE",
        IpcErrorCode.InternalError => "INTERNAL_ERROR",
        _ => "CLIENT_SERVER_ERROR",
    };
}
