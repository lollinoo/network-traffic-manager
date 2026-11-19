using System.Net;
using System.Text.Json.Nodes;
using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Net;

namespace Ntm.Core.Tests.Execution;

public class JournalCodecTests
{
    private static readonly DateTimeOffset Utc = new(2026, 1, 15, 8, 0, 0, TimeSpan.Zero);

    private static JournalRecord Full(JournalRecordKind kind = JournalRecordKind.AddIntent) => new(
        42, kind, Utc, Guid.Parse("11111111-1111-1111-1111-111111111111"), Guid.Parse("22222222-2222-2222-2222-222222222222"),
        "policy-1", 7, 9, "exc-1",
        Guid.Parse("33333333-3333-3333-3333-333333333333"), 0x0006_0000_0000_0001UL,
        Cidr.Parse("203.0.113.0/24"), IPAddress.Parse("198.51.100.1"), 25,
        PriorRouteState.PresentForeign, RouteWriteStatus.AlreadyExists, -2147023436, ReleaseReason.GoneAfterReboot,
        NtmStatusCode.VpnStateUnknown);

    private static JournalRecord Sparse(JournalRecordKind kind = JournalRecordKind.AddIntent) => new(
        0, kind, Utc, Guid.Empty, Guid.Empty, null, 0, 0, null, Guid.Empty, 0, null, null, 0, null, null, 0, null, null);

    public static TheoryData<JournalRecordKind> Kinds()
    {
        var data = new TheoryData<JournalRecordKind>();
        foreach (var kind in Enum.GetValues<JournalRecordKind>())
        {
            data.Add(kind);
        }

        return data;
    }

    private static JsonObject Json(JournalRecord record) => JsonNode.Parse(JournalCodec.Encode(record))!.AsObject();

    [Theory]
    [MemberData(nameof(Kinds))]
    public void JournalCodec_RoundTrip_OptionalFieldsSet(JournalRecordKind kind)
    {
        var record = Full(kind);

        Assert.True(JournalCodec.TryDecode(JournalCodec.Encode(record), out var decoded));
        Assert.Equal(record, decoded);
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public void JournalCodec_RoundTrip_OptionalFieldsNull(JournalRecordKind kind)
    {
        var record = Sparse(kind);

        Assert.True(JournalCodec.TryDecode(JournalCodec.Encode(record), out var decoded));
        Assert.Equal(record, decoded);
    }

    [Fact]
    public void JournalCodec_RoundTrip_Ipv6NextHopAndMaxValues()
    {
        var record = Full() with
        {
            Seq = long.MaxValue, InterfaceLuid = ulong.MaxValue, Metric = uint.MaxValue,
            Destination = Cidr.Parse("2001:db8::/32"), NextHop = IPAddress.Parse("2001:db8::1"),
        };

        Assert.True(JournalCodec.TryDecode(JournalCodec.Encode(record), out var decoded));
        Assert.Equal(record, decoded);
    }

    [Fact]
    public void Encode_TextWithControlCharacters_IsOneLine()
    {
        var record = Full() with { PolicyId = "a\r\nb\nc\rd", ExceptionId = "x" + (char)0x2028 + "y" };

        var line = JournalCodec.Encode(record);

        Assert.DoesNotContain('\n', line);
        Assert.DoesNotContain('\r', line);
        Assert.True(JournalCodec.TryDecode(line, out var decoded));
        Assert.Equal(record, decoded);
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public void Encode_EveryKind_HasNoNewline(JournalRecordKind kind)
    {
        var line = JournalCodec.Encode(Full(kind));

        Assert.DoesNotContain('\n', line);
        Assert.DoesNotContain('\r', line);
    }

    [Fact]
    public void Encode_Enums_AreStrings()
    {
        var json = Json(Full());

        Assert.Equal("AddIntent", (string?)json["kind"]);
        Assert.Equal("PresentForeign", (string?)json["priorState"]);
        Assert.Equal("AlreadyExists", (string?)json["status"]);
        Assert.Equal("GoneAfterReboot", (string?)json["release"]);
        Assert.Equal("VpnStateUnknown", (string?)json["latchCode"]);
    }

    [Fact]
    public void Encode_AddressAndPrefix_AreCanonicalStrings()
    {
        var json = Json(Full());

        Assert.Equal("203.0.113.0/24", (string?)json["destination"]);
        Assert.Equal("198.51.100.1", (string?)json["nextHop"]);
    }

    [Fact]
    public void Encode_NullOptionals_AreWrittenAsNull()
    {
        var json = Json(Sparse());

        Assert.Null(json["policyId"]);
        Assert.True(json.ContainsKey("policyId"));
        Assert.True(json.ContainsKey("latchCode"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not json")]
    [InlineData("{")]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("42")]
    [InlineData("{}")]
    public void TryDecode_Garbage_ReturnsFalse(string? line)
    {
        Assert.False(JournalCodec.TryDecode(line!, out var record));
        Assert.Null(record);
    }

    [Fact]
    public void TryDecode_TruncatedLine_ReturnsFalse()
    {
        var line = JournalCodec.Encode(Full());

        for (var length = 0; length < line.Length; length++)
        {
            Assert.False(JournalCodec.TryDecode(line[..length], out _), $"prefix of length {length}");
        }
    }

    [Fact]
    public void TryDecode_TrailingData_ReturnsFalse()
    {
        var line = JournalCodec.Encode(Full());

        Assert.False(JournalCodec.TryDecode(line + "x", out _));
        Assert.False(JournalCodec.TryDecode(line + line, out _));
        Assert.False(JournalCodec.TryDecode(line + ",", out _));
    }

    [Fact]
    public void TryDecode_UnknownMember_ReturnsFalse()
    {
        var json = Json(Full());
        json["extra"] = 1;

        Assert.False(JournalCodec.TryDecode(json.ToJsonString(), out _));
    }

    [Fact]
    public void TryDecode_DuplicateMember_ReturnsFalse()
    {
        var line = JournalCodec.Encode(Full());
        var duplicated = line.Replace("\"seq\":42", "\"seq\":42,\"seq\":43", StringComparison.Ordinal);

        Assert.NotEqual(line, duplicated);
        Assert.False(JournalCodec.TryDecode(duplicated, out _));
    }

    [Theory]
    [InlineData("seq")]
    [InlineData("kind")]
    [InlineData("utc")]
    [InlineData("batchId")]
    [InlineData("operationId")]
    [InlineData("policyId")]
    [InlineData("policyRevision")]
    [InlineData("networkGeneration")]
    [InlineData("exceptionId")]
    [InlineData("interfaceId")]
    [InlineData("interfaceLuid")]
    [InlineData("destination")]
    [InlineData("nextHop")]
    [InlineData("metric")]
    [InlineData("priorState")]
    [InlineData("status")]
    [InlineData("nativeCode")]
    [InlineData("release")]
    [InlineData("latchCode")]
    public void TryDecode_MissingMember_ReturnsFalse(string member)
    {
        var json = Json(Full());
        Assert.True(json.Remove(member));

        Assert.False(JournalCodec.TryDecode(json.ToJsonString(), out _));
    }

    [Theory]
    [InlineData("kind", "Nope")]
    [InlineData("kind", "addIntent")]
    [InlineData("kind", "0")]
    [InlineData("priorState", "Nope")]
    [InlineData("status", "Nope")]
    [InlineData("release", "Nope")]
    [InlineData("latchCode", "Nope")]
    public void TryDecode_UnknownEnumText_ReturnsFalse(string member, string text)
    {
        var json = Json(Full());
        json[member] = text;

        Assert.False(JournalCodec.TryDecode(json.ToJsonString(), out _));
    }

    [Fact]
    public void TryDecode_NumericEnum_ReturnsFalse()
    {
        var json = Json(Full());
        json["kind"] = 1;

        Assert.False(JournalCodec.TryDecode(json.ToJsonString(), out _));
    }

    [Theory]
    [InlineData("destination", "203.0.113.5/24")]
    [InlineData("destination", "203.0.113.0/033")]
    [InlineData("destination", "203.0.113.0")]
    [InlineData("destination", "nope")]
    [InlineData("nextHop", "198.51.100.001")]
    [InlineData("nextHop", "nope")]
    [InlineData("interfaceId", "not-a-guid")]
    [InlineData("utc", "yesterday")]
    public void TryDecode_NonCanonicalValue_ReturnsFalse(string member, string value)
    {
        var json = Json(Full());
        json[member] = value;

        Assert.False(JournalCodec.TryDecode(json.ToJsonString(), out _));
    }

    [Theory]
    [InlineData("seq", "\"1\"")]
    [InlineData("seq", "1.5")]
    [InlineData("metric", "-1")]
    [InlineData("interfaceLuid", "-1")]
    public void TryDecode_WrongNumberShape_ReturnsFalse(string member, string raw)
    {
        var line = JournalCodec.Encode(Full());
        var json = Json(Full());
        json[member] = null;
        var replaced = json.ToJsonString().Replace($"\"{member}\":null", $"\"{member}\":{raw}", StringComparison.Ordinal);

        Assert.NotEqual(line, replaced);
        Assert.False(JournalCodec.TryDecode(replaced, out _));
    }

    [Fact]
    public void TryDecode_NullInRequiredValueMember_ReturnsFalse()
    {
        var json = Json(Full());
        json["kind"] = null;

        Assert.False(JournalCodec.TryDecode(json.ToJsonString(), out _));
    }

    [Fact]
    public void TryDecode_LeadingAndTrailingWhitespace_IsAccepted()
    {
        var record = Full();

        Assert.True(JournalCodec.TryDecode("  " + JournalCodec.Encode(record) + "\r\n", out var decoded));
        Assert.Equal(record, decoded);
    }
}
