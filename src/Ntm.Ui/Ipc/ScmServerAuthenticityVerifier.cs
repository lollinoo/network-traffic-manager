using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Ntm.Contracts;

namespace Ntm.Ui.Ipc;

// Gathers the facts as a standard user (query rights only) and lets the pure rules decide.
// Runs on every connection, which also covers PID reuse.
internal sealed class ScmServerAuthenticityVerifier : IServerAuthenticityVerifier
{
    public AuthenticityVerdict Verify(NamedPipeClientStream connectedPipe)
    {
        ArgumentNullException.ThrowIfNull(connectedPipe);
        try
        {
            return ServerAuthenticityRules.Evaluate(GatherFacts(connectedPipe, IpcProtocol.ServiceName), ExpectedServer.Production());
        }
        catch (Exception)
        {
            // fail closed: any failure to learn a fact means the server is not trusted
            return AuthenticityVerdict.QueryFailed;
        }
    }

    // Throws when a query fails for any reason other than "service does not exist".
    internal static ServerFacts GatherFacts(NamedPipeClientStream pipe, string serviceName)
    {
        var handle = pipe.SafePipeHandle;
        if (!ClientNative.GetNamedPipeServerProcessId(handle, out var serverPid))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        if (!ClientNative.GetNamedPipeServerSessionId(handle, out var serverSession))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        var owner = pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier))?.Value;
        return QueryService(serviceName) is { } service
            ? new ServerFacts(serverSession, serverPid, true, service.Running, service.ProcessId, service.BinaryPathName, service.StartName, owner)
            : new ServerFacts(serverSession, serverPid, false, false, null, null, null, owner);
    }

    private sealed record ServiceInfo(bool Running, uint ProcessId, string? BinaryPathName, string? StartName);

    // null = the service is not installed
    private static ServiceInfo? QueryService(string serviceName)
    {
        var scm = ClientNative.OpenSCManagerW(null, null, ClientNative.ScManagerConnect);
        if (scm == 0)
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        try
        {
            var service = ClientNative.OpenServiceW(scm, serviceName, ClientNative.ServiceQueryStatus | ClientNative.ServiceQueryConfig);
            if (service == 0)
            {
                var error = Marshal.GetLastPInvokeError();
                return error == ClientNative.ErrorServiceDoesNotExist ? null : throw new Win32Exception(error);
            }

            try
            {
                if (!ClientNative.QueryServiceStatusEx(service, ClientNative.ScStatusProcessInfo, out var status, (uint)Marshal.SizeOf<ClientNative.ServiceStatusProcess>(), out _))
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError());
                }

                var (binaryPath, startName) = QueryConfig(service);
                return new ServiceInfo(status.CurrentState == ClientNative.ServiceRunning, status.ProcessId, binaryPath, startName);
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

    private static unsafe (string? BinaryPathName, string? StartName) QueryConfig(nint service)
    {
        // the first call only reports the required size
        _ = ClientNative.QueryServiceConfigW(service, null, 0, out var needed);
        if (Marshal.GetLastPInvokeError() != ClientNative.ErrorInsufficientBuffer || needed == 0)
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        var buffer = NativeMemory.Alloc(needed);
        try
        {
            if (!ClientNative.QueryServiceConfigW(service, buffer, needed, out _))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            }

            var config = (ClientNative.QueryServiceConfig*)buffer;
            return (Marshal.PtrToStringUni(config->BinaryPathName), Marshal.PtrToStringUni(config->ServiceStartName));
        }
        finally
        {
            NativeMemory.Free(buffer);
        }
    }
}
