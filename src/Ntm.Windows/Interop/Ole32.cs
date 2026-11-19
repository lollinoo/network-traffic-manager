using System.Runtime.InteropServices;

namespace Ntm.Windows.Interop;

internal static partial class Ole32
{
    internal const uint CoinitMultithreaded = 0x0;
    internal const uint ClsctxAll = 0x17;

    [LibraryImport("ole32.dll")]
    internal static partial int CoInitializeEx(nint reserved, uint coInit);

    [LibraryImport("ole32.dll")]
    internal static partial void CoUninitialize();

    [LibraryImport("ole32.dll")]
    internal static partial int CoCreateInstance(in Guid clsid, nint outer, uint clsContext, in Guid iid, out nint instance);
}
