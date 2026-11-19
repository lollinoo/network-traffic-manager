using System.Text;

namespace Ntm.Core.Codes;

// PascalCase <-> SCREAMING_SNAKE: VpnStateUnknown <-> "VPN_STATE_UNKNOWN", Ok <-> "OK", ProbeOk <-> "PROBE_OK".
public static class WireName
{
    // Only defined enum names have a wire name; numbers and flag combinations throw.
    public static string Of<TEnum>(TEnum value) where TEnum : struct, Enum
    {
        var name = Enum.GetName(value)
            ?? throw new ArgumentOutOfRangeException(nameof(value), "The value is not a single defined enum member.");

        var wire = new StringBuilder(name.Length + 4);
        for (var i = 0; i < name.Length; i++)
        {
            if (i > 0 && char.IsUpper(name[i]))
            {
                wire.Append('_');
            }

            wire.Append(char.ToUpperInvariant(name[i]));
        }

        return wire.ToString();
    }

    // Exact match only: no trimming, no case folding, no numbers.
    public static bool TryParse<TEnum>(string? wire, out TEnum value) where TEnum : struct, Enum
    {
        if (wire is not null)
        {
            foreach (var candidate in Enum.GetValues<TEnum>())
            {
                if (string.Equals(Of(candidate), wire, StringComparison.Ordinal))
                {
                    value = candidate;
                    return true;
                }
            }
        }

        value = default;
        return false;
    }
}
