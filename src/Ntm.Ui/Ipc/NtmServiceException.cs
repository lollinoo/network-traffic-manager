using Ntm.Contracts;

namespace Ntm.Ui.Ipc;

public enum NtmClientFailure
{
    NotInstalled,
    NotRunning,
    NotAuthentic,
    Timeout,
    Busy,
    ProtocolMismatch,
    ServerError,
}

// the only exception the client surfaces; carries codes, never server text
public sealed class NtmServiceException : Exception
{
    public NtmServiceException()
        : this(NtmClientFailure.ProtocolMismatch)
    {
    }

    public NtmServiceException(string message)
        : base(message)
    {
    }

    public NtmServiceException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    public NtmServiceException(
        NtmClientFailure failure,
        IpcErrorCode? serverError = null,
        TimeSpan? retryAfter = null,
        Exception? inner = null)
        : base(failure.ToString(), inner)
    {
        Failure = failure;
        ServerError = serverError;
        RetryAfter = retryAfter;
    }

    public NtmClientFailure Failure { get; }

    // set when the service answered with an error (Failure is ServerError, or Busy from the server)
    public IpcErrorCode? ServerError { get; }

    public TimeSpan? RetryAfter { get; }
}
