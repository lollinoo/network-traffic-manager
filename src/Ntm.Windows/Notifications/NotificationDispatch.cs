using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using Ntm.Core.Inventory;

namespace Ntm.Windows.Notifications;

// Native callbacks receive only an integer context id, looked up here (no GCHandle): a late callback after
// deregistration finds nothing and is ignored. Callbacks never block, lock, throw or touch the OS-owned row.
internal static unsafe class NotificationDispatch
{
    private static readonly ConcurrentDictionary<nint, ChangeDebouncer> Targets = new();
    private static long _lastId;

    internal static int Count => Targets.Count;

    internal static nint Register(ChangeDebouncer debouncer)
    {
        var id = (nint)Interlocked.Increment(ref _lastId);
        Targets[id] = debouncer;
        return id;
    }

    internal static void Unregister(nint id) => Targets.TryRemove(id, out _);

    [SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "A native callback must never throw.")]
    internal static void Dispatch(nint ctx, NetworkChangeKinds kinds)
    {
        try
        {
            if (Targets.TryGetValue(ctx, out var debouncer))
            {
                debouncer.Notify(kinds);
            }
        }
        catch
        {
            // Swallowed on purpose: an exception must not unwind into native code.
        }
    }

    [UnmanagedCallersOnly]
    internal static void OnRouteChange(nint ctx, void* row, int notificationType) => Dispatch(ctx, NetworkChangeKinds.Route);

    [UnmanagedCallersOnly]
    internal static void OnInterfaceChange(nint ctx, void* row, int notificationType) => Dispatch(ctx, NetworkChangeKinds.Interface);

    [UnmanagedCallersOnly]
    internal static void OnAddressChange(nint ctx, void* row, int notificationType) => Dispatch(ctx, NetworkChangeKinds.Address);
}
