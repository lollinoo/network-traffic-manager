using System.Runtime.InteropServices;

namespace Ntm.Windows.Interop;

// Fail-closed guards for the hand-written 64-bit struct layouts: callers must refuse to read native memory when a guard fails.
internal static unsafe class InteropGuard
{
    // The offsets in IpHlpApi.Structs.cs are the 64-bit Windows layouts (x64 and ARM64 share them); a 32-bit process would misread every node.
    internal static bool IsSupportedProcess => Environment.Is64BitProcess;

    // IP_ADAPTER_ADDRESSES grows with the OS; a node shorter than the struct we compile against must not be dereferenced.
    internal static bool IsAdapterNodeLengthValid(uint length) => length >= (uint)sizeof(IP_ADAPTER_ADDRESSES);

    // Read-only self-check: number of adapter nodes the OS returns that are shorter than IP_ADAPTER_ADDRESSES,
    // or -1 when the process guard or the call itself fails.
    internal static int CountShortAdapterNodes()
    {
        if (!IsSupportedProcess)
        {
            return -1;
        }

        uint size = 15 * 1024;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            byte* buffer = (byte*)NativeMemory.Alloc(size);
            try
            {
                uint status = IpHlpApi.GetAdaptersAddresses(SockAddr.AfUnspec, IpHlpApi.AdapterFlags, 0, (IP_ADAPTER_ADDRESSES*)buffer, ref size);
                if (status == Win32Error.NoData)
                {
                    return 0;
                }

                if (status == Win32Error.Success)
                {
                    int shortNodes = 0;
                    for (IP_ADAPTER_ADDRESSES* node = (IP_ADAPTER_ADDRESSES*)buffer; node is not null; node = node->Next)
                    {
                        if (!IsAdapterNodeLengthValid(node->Length))
                        {
                            shortNodes++;
                        }
                    }

                    return shortNodes;
                }

                if (status != Win32Error.BufferOverflow)
                {
                    return -1;
                }

                size += 4096;
            }
            finally
            {
                NativeMemory.Free(buffer);
            }
        }

        return -1;
    }
}
