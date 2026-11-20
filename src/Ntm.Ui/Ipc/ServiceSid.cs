using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;

namespace Ntm.Ui.Ipc;

internal static class ServiceSid
{
    // Per-service SID: S-1-5-80-{SHA1(UTF-16LE(UPPER(name))) as five little-endian uint32}.
    [SuppressMessage("Security", "CA5350:Do Not Use Weak Cryptographic Algorithms", Justification = "Windows derives the per-service SID with SHA-1; it is an identifier, not a security hash.")]
    public static string For(string serviceName)
    {
        ArgumentException.ThrowIfNullOrEmpty(serviceName);
        var hash = SHA1.HashData(Encoding.Unicode.GetBytes(serviceName.ToUpperInvariant()));
        var sid = new StringBuilder("S-1-5-80");
        for (var i = 0; i < hash.Length; i += sizeof(uint))
        {
            sid.Append('-').Append(BinaryPrimitives.ReadUInt32LittleEndian(hash.AsSpan(i)));
        }

        return sid.ToString();
    }
}
