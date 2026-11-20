using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Ntm.Core.Policy;

public sealed record PolicyParseResult(PolicyDocument? Document, string ContentSha256, PolicyIssue? Error);

// SPEC 9.2: strict JSON read of policy.json. Issues carry a JSON pointer, never a value from the file.
public static partial class PolicyParser
{
    public const int MaxBytes = 256 * 1024;

    // The only way to tell an unmapped member from other read errors; pinned by PolicyParserTests.
    private const string UnmappedMemberMessage = "could not be mapped";

    // Required by the schema, null allowed ("section", "member").
    private static readonly (string Section, string Member)[] RequiredNullableMembers =
        [("authorization", "reference"), ("authorization", "validUntilUtc"), ("browser", "approvedProxyEndpoint")];

    // Optional in the schema: absent is fine, null is not.
    private static readonly (string Section, string Member)[] OptionalMembers =
    [
        ("network", "expectedDnsSuffixes"), ("network", "expectedGatewayPrefixes"),
        ("vpn", "adapterIds"), ("vpn", "expectedAdapterDescriptions"), ("vpn", "expectedServiceNames"),
    ];

    private static readonly string[] OptionalTargetMembers = ["path", "viaProxy"];

    public static PolicyParseResult Parse(ReadOnlySpan<byte> utf8)
    {
        var sha = Convert.ToHexStringLower(SHA256.HashData(utf8));
        if (utf8.Length > MaxBytes)
        {
            return Fail(sha, PolicyErrorCode.PolicyTooLarge, "");
        }

        if (utf8.StartsWith(Encoding.UTF8.Preamble))
        {
            return Fail(sha, PolicyErrorCode.PolicyMalformed, "");
        }

        try
        {
            var document = JsonSerializer.Deserialize(utf8, PolicyJsonContext.Strict.PolicyDocument);
            if (document is null)
            {
                return Fail(sha, PolicyErrorCode.PolicyMalformed, "");
            }

            return FindNullabilityDefect(utf8) is { } defect
                ? new PolicyParseResult(null, sha, defect)
                : new PolicyParseResult(document, sha, null);
        }
        catch (JsonException ex)
        {
            var code = ex.Message.Contains(UnmappedMemberMessage, StringComparison.Ordinal)
                ? PolicyErrorCode.UnknownField
                : PolicyErrorCode.PolicyMalformed;
            return Fail(sha, code, ToJsonPointer(ex.Path));
        }
    }

    private static PolicyParseResult Fail(string sha, PolicyErrorCode code, string path)
        => new(null, sha, new PolicyIssue(code, IssueSeverity.Error, path));

    // The document model reads an absent member and an explicit null alike, but the schema tells them apart: the nullable members it
    // lists as required must be present, and the optional ones may be absent but never null. Run after a successful read, so the JSON
    // is a well-formed object. A section that is itself missing or not an object is left to the validator.
    private static PolicyIssue? FindNullabilityDefect(ReadOnlySpan<byte> utf8)
    {
        var reader = new Utf8JsonReader(utf8);
        using var json = JsonDocument.ParseValue(ref reader);
        var root = json.RootElement;

        foreach (var (section, member) in RequiredNullableMembers)
        {
            if (Member(root, section) is { ValueKind: JsonValueKind.Object } parent && !parent.TryGetProperty(member, out _))
            {
                return new PolicyIssue(PolicyErrorCode.MissingField, IssueSeverity.Error, $"/{section}/{member}");
            }
        }

        foreach (var (section, member) in OptionalMembers)
        {
            if (IsExplicitNull(Member(root, section), member))
            {
                return new PolicyIssue(PolicyErrorCode.PolicyMalformed, IssueSeverity.Error, $"/{section}/{member}");
            }
        }

        var targets = Member(Member(root, "health"), "targets");
        for (var i = 0; targets.ValueKind == JsonValueKind.Array && i < targets.GetArrayLength(); i++)
        {
            foreach (var member in OptionalTargetMembers)
            {
                if (IsExplicitNull(targets[i], member))
                {
                    return new PolicyIssue(PolicyErrorCode.PolicyMalformed, IssueSeverity.Error, $"/health/targets/{i}/{member}");
                }
            }
        }

        return null;
    }

    // The member of an object, or an Undefined element when the parent is not an object or has no such member.
    private static JsonElement Member(JsonElement parent, string name)
        => parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(name, out var value) ? value : default;

    private static bool IsExplicitNull(JsonElement parent, string name) => Member(parent, name).ValueKind == JsonValueKind.Null;

    // "$.network.routeExceptions[0]['a.b']" -> "/network/routeExceptions/0/a.b" (RFC 6901 escaping); "$" -> "".
    private static string ToJsonPointer(string? path)
    {
        var pointer = new StringBuilder();
        foreach (Match token in PathToken().Matches(path ?? ""))
        {
            pointer.Append('/').Append(token.Groups["s"].Value.Replace("~", "~0", StringComparison.Ordinal).Replace("/", "~1", StringComparison.Ordinal));
        }

        return pointer.ToString();
    }

    [GeneratedRegex(@"\.(?<s>[^.\[]*)|\[(?<s>\d+)\]|\['(?<s>.*?)'\]", RegexOptions.CultureInvariant)]
    private static partial Regex PathToken();
}
