using System.Globalization;
using Ntm.Core.Policy;

namespace Ntm.Core.Tests.Policy;

public class PolicyRulesTests
{
    private static readonly string Id64 = "a" + new string('9', 63);

    [Theory]
    [InlineData("a")]
    [InlineData("Z")]
    [InlineData("ntm-x-pilot")]
    [InlineData("route_1")]
    [InlineData("A9_-")]
    public void IsValidId_ValidShape_True(string value)
    {
        Assert.True(PolicyRules.IsValidId(value));
    }

    [Fact]
    public void IsValidId_Exactly64Chars_True()
    {
        Assert.True(PolicyRules.IsValidId(Id64));
    }

    [Fact]
    public void IsValidId_65Chars_False()
    {
        Assert.False(PolicyRules.IsValidId(Id64 + "a"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("1abc")]
    [InlineData("-abc")]
    [InlineData("_abc")]
    [InlineData(" abc")]
    [InlineData("abc ")]
    [InlineData("a.b")]
    [InlineData("a/b")]
    [InlineData("a:b")]
    [InlineData("a b")]
    [InlineData("café")]
    [InlineData("a\n")]
    [InlineData("a\r\n")]
    public void IsValidId_InvalidShape_False(string? value)
    {
        Assert.False(PolicyRules.IsValidId(value));
    }

    [Theory]
    [InlineData("2026-01-02T03:04:05Z", 0L)]
    [InlineData("2026-01-02T03:04:05.5Z", 5_000_000L)]
    [InlineData("2026-01-02T03:04:05.1234567Z", 1_234_567L)]
    public void TryParseUtc_UtcIso8601_ParsesAsUtc(string value, long fractionTicks)
    {
        var parsed = PolicyRules.TryParseUtc(value, out var utc);

        Assert.True(parsed);
        Assert.Equal(new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero).AddTicks(fractionTicks), utc);
        Assert.Equal(TimeSpan.Zero, utc.Offset);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("2026-01-02")]
    [InlineData("2026-01-02T03:04:05")]
    [InlineData("2026-01-02T03:04:05+00:00")]
    [InlineData("2026-01-02T03:04:05+02:00")]
    [InlineData("2026-01-02T03:04:05z")]
    [InlineData("2026-01-02t03:04:05Z")]
    [InlineData(" 2026-01-02T03:04:05Z")]
    [InlineData("2026-01-02T03:04:05Z ")]
    [InlineData("2026-01-02 03:04:05Z")]
    [InlineData("2026-01-02T03:04Z")]
    [InlineData("2026-01-02T03:04:05.Z")]
    [InlineData("2026-01-02T03:04:05.12345678Z")]
    [InlineData("2026-1-2T3:4:5Z")]
    [InlineData("20260102T030405Z")]
    [InlineData("2026-13-02T03:04:05Z")]
    [InlineData("2026-02-30T03:04:05Z")]
    [InlineData("2026-01-02T24:00:00Z")]
    [InlineData("2026-01-02T03:04:60Z")]
    public void TryParseUtc_NotStrictUtcIso8601_FalseAndDefault(string? value)
    {
        var parsed = PolicyRules.TryParseUtc(value, out var utc);

        Assert.False(parsed);
        Assert.Equal(default, utc);
    }

    [Theory]
    [InlineData("th-TH")]
    [InlineData("ar-SA")]
    [InlineData("it-IT")]
    public void TryParseUtc_NonInvariantCurrentCulture_StillParsesGregorian(string cultureName)
    {
        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(cultureName);

            var parsed = PolicyRules.TryParseUtc("2026-01-02T03:04:05Z", out var utc);

            Assert.True(parsed);
            Assert.Equal(new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero), utc);
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    [Theory]
    [InlineData("DiagnosticsOnly", PolicyMode.DiagnosticsOnly)]
    [InlineData("ApprovedRoutes", PolicyMode.ApprovedRoutes)]
    public void TryParseEnum_ExactMemberName_Parses(string value, PolicyMode expected)
    {
        var parsed = PolicyRules.TryParseEnum<PolicyMode>(value, out var mode);

        Assert.True(parsed);
        Assert.Equal(expected, mode);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("diagnosticsOnly")]
    [InlineData("diagnosticsonly")]
    [InlineData("DIAGNOSTICSONLY")]
    [InlineData("0")]
    [InlineData("1")]
    [InlineData("2")]
    [InlineData("-1")]
    [InlineData(" ApprovedRoutes")]
    [InlineData("ApprovedRoutes ")]
    [InlineData("DiagnosticsOnly,ApprovedRoutes")]
    [InlineData("Unknown")]
    public void TryParseEnum_NotAnExactMemberName_FalseAndDefault(string? value)
    {
        var parsed = PolicyRules.TryParseEnum<PolicyMode>(value, out var mode);

        Assert.False(parsed);
        Assert.Equal(default, mode);
    }

    [Theory]
    [InlineData("00000000-0000-0000-0000-000000000000")]
    [InlineData("a1b2c3d4-0000-4000-8000-00000000abcd")]
    [InlineData("A1B2C3D4-0000-4000-8000-00000000ABCD")]
    public void TryParseGuid_HyphenatedHex_Parses(string value)
    {
        var parsed = PolicyRules.TryParseGuid(value, out var guid);

        Assert.True(parsed);
        Assert.Equal(Guid.ParseExact(value, "D"), guid);
    }

    // Guid parsing alone accepts 0x / + component prefixes in a 36-character text; the schema's hex-only pattern does not.
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("0x000000-0000-0000-0000-000000000000")]
    [InlineData("+0000000-0000-0000-0000-000000000000")]
    [InlineData("00000000-0x00-0000-0000-000000000000")]
    [InlineData("00000000-0000-0x00-0000-000000000000")]
    [InlineData("00000000-0000-0000-0x00-000000000000")]
    [InlineData("00000000-0000-0000-0000-0x0000000000")]
    [InlineData("00000000-+000-0000-0000-000000000000")]
    [InlineData("00000000-0000-0000-0000-00000000000g")]
    [InlineData("{00000000-0000-0000-0000-000000000000}")]
    [InlineData("00000000000000000000000000000000")]
    [InlineData(" 00000000-0000-0000-0000-000000000000")]
    [InlineData("00000000-0000-0000-0000-000000000000 ")]
    public void TryParseGuid_NotStrictHyphenatedHex_FalseAndDefault(string? value)
    {
        var parsed = PolicyRules.TryParseGuid(value, out var guid);

        Assert.False(parsed);
        Assert.Equal(Guid.Empty, guid);
    }

    [Fact]
    public void TryParseEnum_OtherEnumType_ParsesItsOwnMembers()
    {
        Assert.True(PolicyRules.TryParseEnum<ProbeProtocol>("Https", out var protocol));
        Assert.Equal(ProbeProtocol.Https, protocol);
        Assert.False(PolicyRules.TryParseEnum<ProbeProtocol>("ApprovedRoutes", out _));
    }
}
