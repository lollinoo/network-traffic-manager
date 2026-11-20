using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Ntm.Core.Net;

public enum CidrError { None, Empty, MissingPrefix, BadAddress, BadPrefix, ScopeIdNotAllowed, HostBitsSet, NotCanonical }

// Stored as UInt128 network bits + prefix + family. default(Cidr) has Family = Unspecified and is invalid.
// Only canonical text is accepted and every instance round-trips through ToString/TryParse. IPv4-mapped IPv6 prefixes are not
// representable (they are non-canonical); IPv6 addresses are compared as IPv6 and never as the IPv4 they map.
public readonly struct Cidr : IEquatable<Cidr>, IComparable<Cidr>
{
    private readonly UInt128 _bits;

    private Cidr(AddressFamily family, UInt128 bits, int prefixLength)
    {
        Family = family;
        _bits = bits;
        PrefixLength = prefixLength;
    }

    public AddressFamily Family { get; }

    public int PrefixLength { get; }

    public IPAddress Network => Family switch
    {
        AddressFamily.InterNetwork => ToAddress(_bits, 4),
        AddressFamily.InterNetworkV6 => ToAddress(_bits, 16),
        _ => throw new InvalidOperationException("default(Cidr) has no network address."),
    };

    public bool IsIpv4 => Family == AddressFamily.InterNetwork;

    public bool IsDefault => Family != AddressFamily.Unspecified && PrefixLength == 0;

    // Strict canonical text only: exactly what ToString() produces for the parsed value.
    public static bool TryParse(string? text, out Cidr value, out CidrError error)
    {
        value = default;
        if (string.IsNullOrWhiteSpace(text))
        {
            error = CidrError.Empty;
            return false;
        }

        var slash = text.IndexOf('/', StringComparison.Ordinal);
        var prefixText = slash < 0 ? string.Empty : text[(slash + 1)..];
        if (prefixText.Length == 0)
        {
            error = CidrError.MissingPrefix;
            return false;
        }

        var addressText = text[..slash];
        if (addressText.Contains('%', StringComparison.Ordinal))
        {
            error = CidrError.ScopeIdNotAllowed;
            return false;
        }

        if (!IPAddress.TryParse(addressText, out var address))
        {
            error = CidrError.BadAddress;
            return false;
        }

        var maxPrefix = MaxPrefixLength(address.AddressFamily);
        if (!TryParsePrefixLength(prefixText, maxPrefix, out var prefixLength))
        {
            error = CidrError.BadPrefix;
            return false;
        }

        // Any text that does not round-trip is non-canonical: leading zeros, short forms, uppercase or uncompressed IPv6,
        // brackets, surrounding whitespace, IPv4-mapped IPv6.
        if (address.IsIPv4MappedToIPv6 || !string.Equals(text, $"{address}/{prefixLength}", StringComparison.Ordinal))
        {
            error = CidrError.NotCanonical;
            return false;
        }

        var bits = ToBits(address);
        if ((bits & ~Mask(address.AddressFamily, prefixLength)) != 0)
        {
            error = CidrError.HostBitsSet;
            return false;
        }

        value = new Cidr(address.AddressFamily, bits, prefixLength);
        error = CidrError.None;
        return true;
    }

    // FormatException; the message never echoes the input.
    public static Cidr Parse(string text) =>
        TryParse(text, out var value, out var error) ? value : throw new FormatException($"Invalid CIDR prefix: {error}.");

    // Masks host bits. IPv4-mapped IPv6 addresses are refused (callers must MapToIPv4 first); the scope id is ignored.
    public static Cidr FromAddress(IPAddress address, int prefixLength)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6)
        {
            throw new ArgumentException("IPv4-mapped IPv6 addresses are not supported; use MapToIPv4().", nameof(address));
        }

        var family = address.AddressFamily;
        ArgumentOutOfRangeException.ThrowIfNegative(prefixLength);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(prefixLength, MaxPrefixLength(family), nameof(prefixLength));
        return new Cidr(family, ToBits(address) & Mask(family, prefixLength), prefixLength);
    }

    // /32 or /128.
    public static Cidr Host(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return FromAddress(address, MaxPrefixLength(address.AddressFamily));
    }

    public bool Contains(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return address.AddressFamily == Family && Family != AddressFamily.Unspecified
            && (ToBits(address) & Mask(Family, PrefixLength)) == _bits;
    }

    public bool Contains(Cidr other) =>
        other.Family == Family && Family != AddressFamily.Unspecified && other.PrefixLength >= PrefixLength
        && (other._bits & Mask(Family, PrefixLength)) == _bits;

    // Families never overlap; an overlap is one prefix containing the other.
    public bool Overlaps(Cidr other) => Contains(other) || other.Contains(this);

    public bool Equals(Cidr other) => Family == other.Family && PrefixLength == other.PrefixLength && _bits == other._bits;

    public override bool Equals(object? obj) => obj is Cidr other && Equals(other);

    public override int GetHashCode() => HashCode.Combine(Family, _bits, PrefixLength);

    // Family, then network bits, then prefix length.
    public int CompareTo(Cidr other)
    {
        var byFamily = Family.CompareTo(other.Family);
        if (byFamily != 0)
        {
            return byFamily;
        }

        var byBits = _bits.CompareTo(other._bits);
        return byBits != 0 ? byBits : PrefixLength.CompareTo(other.PrefixLength);
    }

    // "10.1.0.0/16", "2001:db8::/32"; empty for default(Cidr).
    public override string ToString() => Family == AddressFamily.Unspecified ? string.Empty : $"{Network}/{PrefixLength}";

    public static bool operator ==(Cidr left, Cidr right) => left.Equals(right);

    public static bool operator !=(Cidr left, Cidr right) => !left.Equals(right);

    public static bool operator <(Cidr left, Cidr right) => left.CompareTo(right) < 0;

    public static bool operator <=(Cidr left, Cidr right) => left.CompareTo(right) <= 0;

    public static bool operator >(Cidr left, Cidr right) => left.CompareTo(right) > 0;

    public static bool operator >=(Cidr left, Cidr right) => left.CompareTo(right) >= 0;

    private static int MaxPrefixLength(AddressFamily family) => family == AddressFamily.InterNetwork ? 32 : 128;

    // Network mask in the low 32 (IPv4) or 128 (IPv6) bits.
    private static UInt128 Mask(AddressFamily family, int prefixLength)
    {
        if (prefixLength == 0)
        {
            return UInt128.Zero;
        }

        var width = MaxPrefixLength(family);
        var ones = UInt128.MaxValue >> (128 - width);
        return (ones << (width - prefixLength)) & ones;
    }

    private static UInt128 ToBits(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[16];
        address.TryWriteBytes(bytes, out var written);
        return written == 4 ? BinaryPrimitives.ReadUInt32BigEndian(bytes) : BinaryPrimitives.ReadUInt128BigEndian(bytes);
    }

    private static IPAddress ToAddress(UInt128 bits, int length)
    {
        Span<byte> bytes = stackalloc byte[16];
        if (length == 4)
        {
            BinaryPrimitives.WriteUInt32BigEndian(bytes, (uint)bits);
        }
        else
        {
            BinaryPrimitives.WriteUInt128BigEndian(bytes, bits);
        }

        return new IPAddress(bytes[..length]);
    }

    // Plain ASCII digits only (no sign, no whitespace); a leading zero is accepted here and rejected later as non-canonical.
    private static bool TryParsePrefixLength(string text, int max, out int prefixLength)
    {
        prefixLength = 0;
        if (text.Length > 3 || text.AsSpan().ContainsAnyExceptInRange('0', '9'))
        {
            return false;
        }

        prefixLength = int.Parse(text, CultureInfo.InvariantCulture);
        return prefixLength <= max;
    }
}
