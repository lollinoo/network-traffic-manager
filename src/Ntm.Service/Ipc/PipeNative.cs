using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Ntm.Service.Ipc;

// Raw Win32 pipe calls. CreateNamedPipeW is used for every instance because NamedPipeServerStream cannot set
// PIPE_REJECT_REMOTE_CLIENTS; the other calls read the connected client's identity without impersonating by name.
internal static unsafe partial class PipeNative
{
    internal const uint PipeAccessDuplex = 0x00000003;
    internal const uint FileFlagOverlapped = 0x40000000;
    internal const uint FileFlagFirstPipeInstance = 0x00080000;
    internal const uint PipeTypeByte = 0x00000000;
    internal const uint PipeReadModeByte = 0x00000000;
    internal const uint PipeWait = 0x00000000;
    internal const uint PipeRejectRemoteClients = 0x00000008;
    internal const uint TokenQuery = 0x0008;
    internal const int TokenSessionId = 12;
    internal const int TokenImpersonationLevel = 9;

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public uint Length;
        public byte* SecurityDescriptor;
        public int InheritHandle;
    }

    // Creates one pipe instance with an explicit security descriptor; the caller reads Marshal.GetLastPInvokeError on an invalid handle.
    internal static SafePipeHandle CreateInstance(CreatePipeArgs args)
    {
        fixed (byte* descriptor = args.SecurityDescriptor)
        {
            var attributes = new SecurityAttributes
            {
                Length = (uint)sizeof(SecurityAttributes),
                SecurityDescriptor = descriptor,
                InheritHandle = 0,
            };
            return CreateNamedPipeW(args.FullName, args.OpenMode, args.PipeMode, args.MaxInstances,
                args.OutBufferSize, args.InBufferSize, 0, &attributes);
        }
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateNamedPipeW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafePipeHandle CreateNamedPipeW(string name, uint openMode, uint pipeMode, uint maxInstances,
        uint outBufferSize, uint inBufferSize, uint defaultTimeoutMs, SecurityAttributes* securityAttributes);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetNamedPipeClientSessionId(SafePipeHandle pipe, out uint sessionId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint processId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetNamedPipeInfo(SafePipeHandle pipe, out uint flags, out uint outBufferSize,
        out uint inBufferSize, out uint maxInstances);

    [LibraryImport("kernel32.dll")]
    internal static partial nint GetCurrentThread();

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CloseHandle(nint handle);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool OpenThreadToken(nint threadHandle, uint desiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool openAsSelf, out nint tokenHandle);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetTokenInformation(nint tokenHandle, int informationClass, void* information,
        uint informationLength, out uint returnLength);
}
