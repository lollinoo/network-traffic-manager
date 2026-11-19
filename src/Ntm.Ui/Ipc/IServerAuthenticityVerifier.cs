using System.IO.Pipes;

namespace Ntm.Ui.Ipc;

// Result of the fail-closed check the client runs on the pipe server before it sends any byte (FR-11, T14).
internal enum AuthenticityVerdict
{
    Authentic,
    NotInstalled,
    NotRunning,
    WrongSession,
    WrongProcess,
    UntrustedBinaryPath,
    UntrustedAccount,
    UntrustedOwner,
    QueryFailed,
}

internal interface IServerAuthenticityVerifier
{
    AuthenticityVerdict Verify(NamedPipeClientStream connectedPipe);
}
