namespace Ntm.Contracts;

public enum IpcFrameError
{
    InvalidLength,
    TooLarge,
    Truncated,
}

public sealed class IpcFrameException : Exception
{
    public IpcFrameException()
    {
    }

    public IpcFrameException(string message)
        : base(message)
    {
    }

    public IpcFrameException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    public IpcFrameException(IpcFrameError error)
        : base(error.ToString())
    {
        Error = error;
    }

    public IpcFrameError Error { get; }
}
