using System.Runtime.CompilerServices;

namespace Ntm.Windows.Interop;

// Fixed-size blittable buffers for native struct members (BYTE[8], BYTE[16], ULONG[16], BYTE[130]).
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
