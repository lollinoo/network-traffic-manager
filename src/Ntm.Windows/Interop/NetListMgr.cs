using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;

namespace Ntm.Windows.Interop;

// Network List Manager (netprofm.dll) COM surface, read-only. Only the members up to the last
// one the reader calls are declared, so the vtable slot order matches netlistmgr.idl. Slots the
// reader never calls (including every Set* mutator) are placeholders that are never invoked.
internal static class NetListMgr
{
    internal static readonly Guid ClsidNetworkListManager = new("DCB00C01-570F-4A9B-8D69-199FDBA5723B");
    internal static readonly Guid IidNetworkListManager = new("DCB00000-570F-4A9B-8D69-199FDBA5723B");
}

[GeneratedComInterface]
[Guid("00020400-0000-0000-C000-000000000046")]
internal partial interface IDispatchSlots
{
    void GetTypeInfoCount(out uint count);

    void GetTypeInfo(uint index, uint lcid, out nint typeInfo);

    void GetIDsOfNames(in Guid riid, nint names, uint count, uint lcid, nint dispIds);

    void Invoke(int dispId, in Guid riid, uint lcid, ushort flags, nint dispParams, nint result, nint excepInfo, nint argErr);
}

[GeneratedComInterface]
[Guid("DCB00000-570F-4A9B-8D69-199FDBA5723B")]
internal partial interface INetworkListManager : IDispatchSlots
{
    // Slots 7-8 are never called (placeholders).
    void UnusedGetNetworks(int flags, out nint networks);

    void UnusedGetNetwork(in Guid networkId, out nint network);

    void GetNetworkConnections(out IEnumNetworkConnections connections);
}

[GeneratedComInterface]
[Guid("DCB00006-570F-4A9B-8D69-199FDBA5723B")]
internal partial interface IEnumNetworkConnections : IDispatchSlots
{
    // Slot 7 (get__NewEnum) is never called (placeholder).
    void UnusedNewEnum(out nint enumerator);

    // S_OK while an element is returned, S_FALSE at the end of the list.
    [PreserveSig]
    int Next(uint count, out INetworkConnection? connection, out uint fetched);
}

[GeneratedComInterface]
[Guid("DCB00005-570F-4A9B-8D69-199FDBA5723B")]
internal partial interface INetworkConnection : IDispatchSlots
{
    void GetNetwork(out INetwork network);

    // Slots 8-11 are never called (placeholders).
    void UnusedGetIsConnectedToInternet(out int value);

    void UnusedGetIsConnected(out int value);

    void UnusedGetConnectivity(out int value);

    void UnusedGetConnectionId(out Guid connectionId);

    void GetAdapterId(out Guid adapterId);
}

[GeneratedComInterface]
[Guid("DCB00002-570F-4A9B-8D69-199FDBA5723B")]
internal partial interface INetwork : IDispatchSlots
{
    // Slots 7-18 are never called (placeholders, including the Set* mutators).
    void UnusedGetName(out nint name);

    void UnusedSetName(nint name);

    void UnusedGetDescription(out nint description);

    void UnusedSetDescription(nint description);

    void UnusedGetNetworkId(out Guid networkId);

    void UnusedGetDomainType(out int domainType);

    void UnusedGetNetworkConnections(out nint connections);

    void UnusedGetTimeCreatedAndConnected(out uint createdLow, out uint createdHigh, out uint connectedLow, out uint connectedHigh);

    void UnusedGetIsConnectedToInternet(out int value);

    void UnusedGetIsConnected(out int value);

    void UnusedGetConnectivity(out int value);

    // NLM_NETWORK_CATEGORY: 0 Public, 1 Private, 2 DomainAuthenticated.
    void GetCategory(out int category);
}
