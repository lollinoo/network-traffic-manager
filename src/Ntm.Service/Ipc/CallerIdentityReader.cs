using System.ComponentModel;
using System.IO.Pipes;
using System.Security.Principal;

namespace Ntm.Service.Ipc;

// Server-side caller identity (T14, T23): SID, session and admin status come only from the client's pipe token,
// never from the request payload.
internal static unsafe class CallerIdentityReader
{
    // Returns null when the caller must be rejected (any failure to identify the caller is a rejection).
    public static IpcCaller? Read(NamedPipeServerStream pipe, IReadOnlyList<SecurityIdentifier> policyAdminSids)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        ArgumentNullException.ThrowIfNull(policyAdminSids);

        try
        {
            // GetCurrentThread() is a pseudo-handle, so it needs no CloseHandle. openAsSelf = true opens the
            // impersonation token with the server's own rights; an Identification-level token cannot be read otherwise.
            nint token = 0;
            var opened = false;
            pipe.RunAsClient(() => opened = PipeNative.OpenThreadToken(PipeNative.GetCurrentThread(),
                PipeNative.TokenQuery, true, out token));
            if (!opened || token == 0)
            {
                return null;
            }

            try
            {
                return Describe(pipe, token, policyAdminSids);
            }
            finally
            {
                _ = PipeNative.CloseHandle(token);
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or Win32Exception
            or UnauthorizedAccessException or ArgumentException or ObjectDisposedException)
        {
            return null;
        }
    }

    // Pure decision: anonymous callers, levels below Identification, session 0 and a token/pipe session mismatch are refused.
    internal static bool IsAcceptable(bool isAnonymous, TokenImpersonationLevel level, uint tokenSessionId, uint pipeClientSessionId)
    {
        return !isAnonymous
            && level is TokenImpersonationLevel.Identification or TokenImpersonationLevel.Impersonation or TokenImpersonationLevel.Delegation
            && tokenSessionId != 0
            && tokenSessionId == pipeClientSessionId;
    }

    private static IpcCaller? Describe(NamedPipeServerStream pipe, nint token, IReadOnlyList<SecurityIdentifier> policyAdminSids)
    {
        uint tokenSession;
        if (!PipeNative.GetTokenInformation(token, PipeNative.TokenSessionId, &tokenSession, sizeof(uint), out _)
            || !PipeNative.GetNamedPipeClientSessionId(pipe.SafePipeHandle, out var pipeSession)
            || !PipeNative.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var processId))
        {
            return null;
        }

        // The WindowsIdentity constructor duplicates the handle, so the caller still closes its own copy.
        using var identity = new WindowsIdentity(token);
        if (!IsAcceptable(identity.IsAnonymous, identity.ImpersonationLevel, tokenSession, pipeSession)
            || identity.User is not { } user
            || tokenSession > int.MaxValue
            || processId > int.MaxValue)
        {
            return null;
        }

        // IsInRole is CheckTokenMembership: the deny-only Administrators SID of a UAC-filtered token is not a member.
        var principal = new WindowsPrincipal(identity);
        var isPolicyAdmin = false;
        foreach (var sid in policyAdminSids)
        {
            if (principal.IsInRole(sid))
            {
                isPolicyAdmin = true;
                break;
            }
        }

        return new IpcCaller(user.Value, (int)tokenSession, isPolicyAdmin, (int)processId);
    }
}
