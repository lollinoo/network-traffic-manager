using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Ntm.Service.Ipc;

internal readonly record struct CreatePipeArgs(string FullName, uint OpenMode, uint PipeMode, uint MaxInstances,
    uint OutBufferSize, uint InBufferSize, byte[] SecurityDescriptor);

// Creates every pipe instance through CreateNamedPipeW. PIPE_REJECT_REMOTE_CLIENTS is always set;
// FILE_FLAG_FIRST_PIPE_INSTANCE only when firstInstance is true and there is never a fallback without it.
// nativeCreate is the test seam (null = real CreateNamedPipeW).
internal sealed class PipeInstanceFactory(string pipeName, PipeSecurity security, int maxInstances,
    Func<CreatePipeArgs, SafePipeHandle>? nativeCreate = null)
{
    private const uint BufferSize = 64 * 1024;

    private readonly byte[] _securityDescriptor = security.GetSecurityDescriptorBinaryForm();
    private readonly Func<CreatePipeArgs, SafePipeHandle> _nativeCreate = nativeCreate ?? PipeNative.CreateInstance;

    // Throws Win32Exception with the native error on failure (ERROR_ACCESS_DENIED on the first instance = the name is squatted).
    public NamedPipeServerStream Create(bool firstInstance)
    {
        var openMode = PipeNative.PipeAccessDuplex | PipeNative.FileFlagOverlapped
            | (firstInstance ? PipeNative.FileFlagFirstPipeInstance : 0);
        var pipeMode = PipeNative.PipeTypeByte | PipeNative.PipeReadModeByte | PipeNative.PipeWait | PipeNative.PipeRejectRemoteClients;
        var args = new CreatePipeArgs(@"\\.\pipe\" + pipeName, openMode, pipeMode, (uint)maxInstances,
            BufferSize, BufferSize, _securityDescriptor);

        var handle = _nativeCreate(args);
        if (handle.IsInvalid)
        {
            var error = Marshal.GetLastPInvokeError();
            handle.Dispose();
            throw new Win32Exception(error);
        }

        try
        {
            return new NamedPipeServerStream(PipeDirection.InOut, isAsync: true, isConnected: false, handle);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }
}
