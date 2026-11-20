using Ntm.Contracts;

namespace Ntm.Service.Ipc;

// Thrown by a handler to pick the wire error code: BadRequest for an unknown probe id,
// Unavailable while Starting, RateLimited when diagnostics ran less than 30 s ago.
public sealed class IpcRequestException : Exception
{
    public IpcRequestException()
        : this(IpcErrorCode.InternalError)
    {
    }

    public IpcRequestException(string message)
        : base(message)
    {
        Code = IpcErrorCode.InternalError;
    }

    public IpcRequestException(string message, Exception innerException)
        : base(message, innerException)
    {
        Code = IpcErrorCode.InternalError;
    }

    public IpcRequestException(IpcErrorCode code, TimeSpan? retryAfter = null)
        : base(code.ToString())
    {
        Code = code;
        RetryAfter = retryAfter;
    }

    public IpcErrorCode Code { get; }

    public TimeSpan? RetryAfter { get; }
}
