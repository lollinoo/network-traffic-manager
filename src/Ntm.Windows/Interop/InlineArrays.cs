using System.Runtime.CompilerServices;

namespace Ntm.Windows.Interop;

// Fixed-size blittable buffers for native struct members (BYTE[8], BYTE[16], ULONG[16], BYTE[130], BYTE[32], WCHAR[257],
// ULONG64[18]). WCHAR is held as ushort so the layout stays blittable whatever the marshaller's CharSet.
[InlineArray(8)]
internal struct Bytes8
{
    private byte _element;
}

[InlineArray(16)]
internal struct Bytes16
{
    private byte _element;
}

[InlineArray(16)]
internal struct UInts16
{
    private uint _element;
}

[InlineArray(130)]
internal struct Bytes130
{
    private byte _element;
}

[InlineArray(32)]
internal struct Bytes32
{
    private byte _element;
}

// IF_MAX_STRING_SIZE + 1.
[InlineArray(257)]
internal struct WChars257
{
    private ushort _element;
}

[InlineArray(18)]
internal struct UInt64s18
{
    private ulong _element;
}
