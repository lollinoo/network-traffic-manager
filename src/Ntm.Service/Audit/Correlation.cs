using System.Buffers.Binary;

namespace Ntm.Service.Audit;

// Server-generated correlation ids only (never taken from a client).
internal static class Correlation
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private const int Length = 12;

    public static string New()
    {
        Span<byte> bytes = stackalloc byte[16];
        Guid.NewGuid().TryWriteBytes(bytes);
        ulong bits = BinaryPrimitives.ReadUInt64LittleEndian(bytes);
        Span<char> chars = stackalloc char[Length];
        for (int i = 0; i < Length; i++)
        {
            chars[i] = Alphabet[(int)(bits & 31)];
            bits >>= 5;
        }

        return new string(chars);
    }
}
