using System.ComponentModel;
using System.Runtime.CompilerServices;
using Ntm.Core.Inventory;
using Ntm.Core.Ports;
using Ntm.Windows.Interop;

namespace Ntm.Windows.Notifications;

// FR-09 / NFR-04: route, interface and unicast-address notifications coalesced by a ChangeDebouncer.
// The first item is always an Initial generation-0 signal, emitted after registration so that the
// consumer's first snapshot cannot miss a change. One active enumeration per instance.
public sealed class NetworkChangeMonitor(TimeProvider time) : INetworkChangeSource
{
    private const ushort AfUnspec = 0;
    private static readonly TimeSpan Quiet = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan MaxDelay = TimeSpan.FromSeconds(4);

    private int _active;

    public async IAsyncEnumerable<NetworkChangeSignal> WatchAsync([EnumeratorCancellation] CancellationToken ct)
    {
        if (Interlocked.Exchange(ref _active, 1) != 0)
        {
            throw new InvalidOperationException("A change enumeration is already active on this monitor.");
        }

        var debouncer = new ChangeDebouncer(time, Quiet, MaxDelay);
        var ctx = NotificationDispatch.Register(debouncer);
        nint route = 0, iface = 0, address = 0;
        try
        {
            Register(ctx, out route, out iface, out address);
            yield return new NetworkChangeSignal(0, NetworkChangeKinds.Initial, time.GetUtcNow());
            await foreach (var signal in debouncer.ReadAllAsync(ct).ConfigureAwait(false))
            {
                yield return signal;
            }
        }
        finally
        {
            // On the consumer thread, never from a callback thread (Cancel from a callback deadlocks).
            Cancel(route);
            Cancel(iface);
            Cancel(address);
            NotificationDispatch.Unregister(ctx);
            Volatile.Write(ref _active, 0);
        }
    }

    private static unsafe void Register(nint ctx, out nint route, out nint iface, out nint address)
    {
        route = iface = address = 0;
        route = Handle(IpHlpApi.NotifyRouteChange2(AfUnspec, &NotificationDispatch.OnRouteChange, ctx, 0, out var h), h);
        iface = Handle(IpHlpApi.NotifyIpInterfaceChange(AfUnspec, &NotificationDispatch.OnInterfaceChange, ctx, 0, out h), h);
        address = Handle(IpHlpApi.NotifyUnicastIpAddressChange(AfUnspec, &NotificationDispatch.OnAddressChange, ctx, 0, out h), h);
    }

    // A handle is only trusted when the registration succeeded.
    private static nint Handle(uint status, nint handle) =>
        status == 0 ? handle : throw new Win32Exception((int)status);

    private static void Cancel(nint handle)
    {
        if (handle != 0)
        {
            _ = IpHlpApi.CancelMibChangeNotify2(handle);
        }
    }
}
