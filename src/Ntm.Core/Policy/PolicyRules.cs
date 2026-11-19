using System.Globalization;
using System.Text.RegularExpressions;

namespace Ntm.Core.Policy;

internal static partial class PolicyRules
{
    private const int GuidTextLength = 36;

    // No fraction, or exactly 1 to 7 fraction digits ('f' needs every digit, unlike 'F' which also accepts a bare dot).
    private static readonly string[] UtcFormats =
        [.. Enumerable.Range(0, 8).Select(digits => $"yyyy-MM-dd'T'HH:mm:ss{(digits == 0 ? "" : "." + new string('f', digits))}'Z'")];

    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9_-]{0,63}\z", RegexOptions.CultureInvariant)]
    private static partial Regex IdPattern();

    public static bool IsValidId(string? value) => value is not null && IdPattern().IsMatch(value);

    // Hyphenated "D" form only (36 characters, no braces or parentheses). Guid parsing trims surrounding whitespace and accepts
    // 0x / + component prefixes, so the length and the hex-digit-or-hyphen alphabet are checked too (schema parity).
    public static bool TryParseGuid(string? value, out Guid guid)
    {
        guid = default;
        return value is { Length: GuidTextLength }
            && value.All(c => char.IsAsciiHexDigit(c) || c == '-')
            && Guid.TryParseExact(value, "D", out guid);
    }

    // yyyy-MM-ddTHH:mm:ss[.fffffff]Z only; an offset, a missing Z or surrounding whitespace is rejected.
    public static bool TryParseUtc(string? value, out DateTimeOffset utc)
        => DateTimeOffset.TryParseExact(value, UtcFormats, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out utc);

    // Exact PascalCase member name only: no numbers, no other casing, no flag lists.
    public static bool TryParseEnum<TEnum>(string? value, out TEnum result) where TEnum : struct, Enum
    {
        result = default;
        if (value is null || !Enum.IsDefined(typeof(TEnum), value))
        {
            return false;
        }

        result = Enum.Parse<TEnum>(value);
        return true;
    }
}
