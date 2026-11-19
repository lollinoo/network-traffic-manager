using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Ntm.Windows.Interop;

internal static partial class Kernel32
{
    // FILE_NAME_NORMALIZED | VOLUME_NAME_DOS (both are 0).
    internal const uint FinalPathNormalizedDos = 0;

    // Returns the length in characters without the terminating NUL when it fits; when the buffer is too small, the
    // required size including the NUL; 0 on failure.
    [LibraryImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", SetLastError = true)]
    internal static unsafe partial uint GetFinalPathNameByHandle(
        SafeFileHandle file,
        char* filePath,
        uint filePathLength,
        uint flags);
}
