using System.IO.Pipes;
using System.Security.Principal;
using Ntm.Ui.Ipc;

namespace Ntm.Ipc.SecurityTests.TestSupport;

// Test-only authenticity policy for a server hosted inside the test process: the pipe server PID is this
// process and the pipe owner is the current user or its token's default owner (BUILTINAdministrators when elevated). Production defaults are untouched (this lives in the tests).
internal sealed class InProcessServerVerifier : IServerAuthenticityVerifier
{
    public AuthenticityVerdict Verify(NamedPipeClientStream connectedPipe)
    {
        ArgumentNullException.ThrowIfNull(connectedPipe);
        try
        {
            if (!ClientNative.GetNamedPipeServerProcessId(connectedPipe.SafePipeHandle, out var serverPid))
            {
                return AuthenticityVerdict.QueryFailed;
            }

            if (serverPid != (uint)Environment.ProcessId)
            {
                return AuthenticityVerdict.WrongProcess;
            }

            var owner = connectedPipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            using var identity = WindowsIdentity.GetCurrent();
            return owner is not null && (owner == identity.User || owner == identity.Owner) ? AuthenticityVerdict.Authentic : AuthenticityVerdict.UntrustedOwner;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            return AuthenticityVerdict.QueryFailed;
        }
    }
}
