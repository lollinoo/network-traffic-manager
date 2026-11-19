using System.Runtime.InteropServices;

namespace Ntm.Windows.Interop;

// Change-notification imports. The callback receives (callerContext, row, MIB_NOTIFICATION_TYPE) on a thread-pool thread and must
// not touch the row, block, or call CancelMibChangeNotify2; callers pass an integer context id, never a GCHandle or object pointer.
// initialNotification is a BOOLEAN: pass 0 so no callback runs synchronously on the registering thread.
internal static unsafe partial class IpHlpApi
{
    [LibraryImport(Lib)]
    internal static partial uint NotifyRouteChange2(ushort addressFamily, delegate* unmanaged<nint, void*, int, void> callback, nint callerContext, byte initialNotification, out nint notificationHandle);

    [LibraryImport(Lib)]
    internal static partial uint NotifyIpInterfaceChange(ushort addressFamily, delegate* unmanaged<nint, void*, int, void> callback, nint callerContext, byte initialNotification, out nint notificationHandle);

    [LibraryImport(Lib)]
    internal static partial uint NotifyUnicastIpAddressChange(ushort addressFamily, delegate* unmanaged<nint, void*, int, void> callback, nint callerContext, byte initialNotification, out nint notificationHandle);

    [LibraryImport(Lib)]
    internal static partial uint CancelMibChangeNotify2(nint notificationHandle);
}
