using System.Net;
using System.Text.RegularExpressions;
using Ntm.Core.Net;

namespace Ntm.Core.Privacy;

// SPEC 13.2. One level for every caller; every method is idempotent. Text never throws: all patterns are linear or bounded
// and carry a match timeout, and a timeout fails closed (the whole text is redacted).
public static partial class Sanitizer
{
    private const string Redacted = "[REDACTED]";
    private const int TimeoutMs = 500;
    private const RegexOptions Options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

    // "10.20.x.x"; IPv6 "2001:db8:x::" (its /32); IPv4-mapped IPv6 is masked as IPv4; null -> "".
    public static string Address(IPAddress? address)
    {
        if (address is null)
        {
            return string.Empty;
        }

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        Span<byte> bytes = stackalloc byte[16];
        address.TryWriteBytes(bytes, out var written);
        return written == 4
            ? $"{bytes[0]}.{bytes[1]}.x.x"
            : $"{(bytes[0] << 8) | bytes[1]:x}:{(bytes[2] << 8) | bytes[3]:x}:x::";
    }

    // Masked network + "/len"; default(Cidr) -> "".
    public static string Prefix(Cidr prefix) =>
        prefix == default ? string.Empty : $"{Address(prefix.Network)}/{prefix.PrefixLength}";

    // "*.x.example" (last two labels; a single label becomes "*"); IP literals are masked as addresses (an IPv4 keeps its ":port" or "/len").
    public static string Host(string? host)
    {
        var text = host?.Trim().TrimEnd('.') ?? string.Empty;
        if (text.Length == 0 || MaskedAddress().IsMatch(text))
        {
            return text;
        }

        var ipv4 = Ipv4Host().Match(text);
        if (ipv4.Success && IPAddress.TryParse(ipv4.Groups["ip"].Value, out var ipv4Address))
        {
            return Address(ipv4Address) + ipv4.Groups["tail"].Value;
        }

        var literal = text.Length > 1 && text[0] == '[' && text[^1] == ']' ? text[1..^1] : text;
        if (literal.Contains(':', StringComparison.Ordinal) && IPAddress.TryParse(literal, out var address))
        {
            return Address(address);
        }

        var labels = text.Split('.');
        return labels.Length < 2 ? "*" : $"*.{labels[^2]}.{labels[^1]}";
    }

    // Strips secrets, masks IPs and hosts (hosts with at least three labels; shorter names already are their last two labels).
    public static string Text(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        try
        {
            var result = UrlParts().Replace(text, "${scheme}${rest}");
            result = QueryString().Replace(result, string.Empty);
            result = BearerOrBasic().Replace(result, "${scheme} " + Redacted);
            result = HeaderSecret().Replace(result, "${key}${sep}" + Redacted);
            result = KeyValueSecret().Replace(result, "${key}${sep}" + Redacted);
            result = DomainSid().Replace(result, Redacted);
            result = DomainUser().Replace(result, Redacted);
            result = MacAddress().Replace(result, Redacted);
            result = Ipv6Literal().Replace(result, match => IPAddress.TryParse(match.Value, out var address) ? Address(address) : match.Value);
            result = Ipv4Literal().Replace(result, "${a}.${b}.x.x");

            // After the address masks, so "bob@::1" is "bob@0:0:x::" before it is matched: a dotless UPN must not appear on a second pass.
            result = EmailOrUpn().Replace(result, Redacted);
            return DottedHostname().Replace(result, match => Host(match.Value));
        }
        catch (RegexMatchTimeoutException)
        {
            return Redacted;
        }
    }

    // scheme://[userinfo@]rest[?query][#fragment] -> scheme://rest
    [GeneratedRegex(@"(?<![A-Za-z0-9+.-])(?<scheme>[A-Za-z][A-Za-z0-9+.-]{0,15}://)(?:[^\s/?#]*@)?(?<rest>[^\s?#]*)(?:[?#]\S*)?", Options, TimeoutMs)]
    private static partial Regex UrlParts();

    // Request target or schemeless URL (the "scheme://" form is UrlParts): path?query -> path. Not "\\?\C:" device paths or a bare "?".
    [GeneratedRegex(@"(?<=[\w/.~%-])\?\S+", Options, TimeoutMs)]
    private static partial Regex QueryString();

    [GeneratedRegex(@"\b(?<scheme>Bearer|Basic)[ \t]+[\w.~+/=:-]+", Options, TimeoutMs)]
    private static partial Regex BearerOrBasic();

    // HTTP header style: the value runs to the end of the line (Cookie: a=1; b=2).
    [GeneratedRegex(@"(?<key>cookie|authorization)(?<sep>[""']?[ \t]*[:=][ \t]*)[^\r\n]+", Options, TimeoutMs)]
    private static partial Regex HeaderSecret();

    [GeneratedRegex(@"(?<key>pass(?:word|wd|phrase)|pwd|token|secret|key)(?<sep>[""']?[ \t]*[:=][ \t]*)(?:""[^""\r\n]*""?|'[^'\r\n]*'?|[^\s,;&""'<>(){}]+)", Options, TimeoutMs)]
    private static partial Regex KeyValueSecret();

    // Domain, local-account and Entra ID (S-1-12-1) SIDs only; well-known SIDs (S-1-5-18) are not sensitive.
    [GeneratedRegex(@"\bS-1-(?:5-21|12-1)(?:-\d{1,10}){3,5}\b", Options, TimeoutMs)]
    private static partial Regex DomainSid();

    // The domain needs no dot (jdoe@CONTOSO is a UPN too).
    [GeneratedRegex(@"(?<![\w.%+-])[\w.%+-]+@[\w-]{1,63}(?:\.[\w-]{1,63}){0,8}", Options, TimeoutMs)]
    private static partial Regex EmailOrUpn();

    // DOMAIN\user, DNS or NetBIOS domain; up to two capitalised words after the name (CORP\John Smith). The lookbehind keeps path
    // segments (C:\Windows\System32) and UNC names intact; the word lookahead leaves a following DOMAIN\user for its own match.
    [GeneratedRegex(@"(?<![\w.\\-])\w[\w.-]{0,62}\\{1,2}[\w.$-]+(?: (?-i:[A-Z])[\w'.-]*(?![\w'.\\-])){0,2}", Options, TimeoutMs)]
    private static partial Regex DomainUser();

    // Colon or hyphen separated (one separator throughout) and Cisco dotted forms; not a prefix or suffix of a longer hex chain.
    [GeneratedRegex(@"(?<![0-9a-f:.-])(?:[0-9a-f]{2}(?<sep>[:-])(?:[0-9a-f]{2}\k<sep>){4}[0-9a-f]{2}|[0-9a-f]{4}(?:\.[0-9a-f]{4}){2})(?![0-9a-f]|[:.-][0-9a-f])", Options, TimeoutMs)]
    private static partial Regex MacAddress();

    // Candidate only: the evaluator keeps the text when IPAddress rejects it (times, masked output). Only "_" may precede it among
    // word characters: a letter would turn "std::string" into an address.
    [GeneratedRegex(@"(?<![\p{L}\p{N}:.])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:\.\d{1,3}){0,3}", Options, TimeoutMs)]
    private static partial Regex Ipv6Literal();

    // Glued to letters or "_" on either side (dst_10.20.30.40, ip10.20.30.40x) still counts; glued to more digits or octets does not.
    [GeneratedRegex(@"(?<![\d.])(?<a>\d{1,3})\.(?<b>\d{1,3})\.\d{1,3}\.\d{1,3}(?!\d|\.\d)", Options, TimeoutMs)]
    private static partial Regex Ipv4Literal();

    // At least three labels and an alphabetic top label; the lookbehind skips already masked "*.x.example".
    [GeneratedRegex(@"(?<![\w.*-])(?:\w(?:[\w-]{0,61}\w)?\.){2,}[^\W\d_][\w-]{1,62}(?![\w-])", Options, TimeoutMs)]
    private static partial Regex DottedHostname();

    [GeneratedRegex(@"^(?:\d{1,3}\.\d{1,3}\.x\.x|[0-9a-f]{1,4}:[0-9a-f]{1,4}:x::)(?:[:/]\d{1,5})?$", Options, TimeoutMs)]
    private static partial Regex MaskedAddress();

    // IPv4 literal host, optionally bracketed and with ":port" or "/len".
    [GeneratedRegex(@"^\[?(?<ip>\d{1,3}(?:\.\d{1,3}){3})\]?(?<tail>[:/]\d{1,5})?$", Options, TimeoutMs)]
    private static partial Regex Ipv4Host();
}
