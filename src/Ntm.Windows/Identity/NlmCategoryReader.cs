using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using Ntm.Core.Inventory;
using Ntm.Windows.Interop;

namespace Ntm.Windows.Identity;

// Reads the Windows Network List Manager category of every connection, keyed by adapter GUID.
// Read-only: no mutator of the COM API is ever called. Any failure or timeout yields null.
internal static class NlmCategoryReader
{
    private static readonly TimeSpan JoinTimeout = TimeSpan.FromSeconds(5);

    public static IReadOnlyDictionary<Guid, NetworkCategory>? Read()
    {
        IReadOnlyDictionary<Guid, NetworkCategory>? result = null;
        var worker = new Thread(() => result = ReadOnMtaThread())
        {
            IsBackground = true,
            Name = "ntm-nlm-reader",
        };
        worker.SetApartmentState(ApartmentState.MTA);
        worker.Start();

        return worker.Join(JoinTimeout) ? Volatile.Read(ref result) : null;
    }

    private static Dictionary<Guid, NetworkCategory>? ReadOnMtaThread()
    {
        if (Ole32.CoInitializeEx(0, Ole32.CoinitMultithreaded) < 0)
        {
            return null;
        }

        try
        {
            return Enumerate();
        }
        catch (Exception ex) when (ex is COMException or InvalidCastException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
        finally
        {
            Ole32.CoUninitialize();
        }
    }

    private static Dictionary<Guid, NetworkCategory> Enumerate()
    {
        var clsid = NetListMgr.ClsidNetworkListManager;
        var iid = NetListMgr.IidNetworkListManager;
        Marshal.ThrowExceptionForHR(Ole32.CoCreateInstance(in clsid, 0, Ole32.ClsctxAll, in iid, out var pointer));

        var wrappers = new StrategyBasedComWrappers();
        INetworkListManager manager;
        try
        {
            manager = (INetworkListManager)wrappers.GetOrCreateObjectForComInstance(pointer, CreateObjectFlags.UniqueInstance);
        }
        finally
        {
            Marshal.Release(pointer);
        }

        var map = new Dictionary<Guid, NetworkCategory>();
        manager.GetNetworkConnections(out var connections);
        while (connections.Next(1, out var connection, out var fetched) == 0 && fetched == 1 && connection is not null)
        {
            connection.GetAdapterId(out var adapterId);
            connection.GetNetwork(out var network);
            network.GetCategory(out var raw);

            if (raw is >= 0 and <= 2)
            {
                var category = (NetworkCategory)raw;
                // One adapter can carry several connections: keep the least trusted category (fail closed).
                map[adapterId] = map.TryGetValue(adapterId, out var existing) && existing < category ? existing : category;
            }
        }

        return map;
    }
}
