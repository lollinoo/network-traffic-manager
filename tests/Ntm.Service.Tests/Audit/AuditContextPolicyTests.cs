using Ntm.Service.Audit;

namespace Ntm.Service.Tests.Audit;

public sealed class AuditContextPolicyTests
{
    private static Dictionary<string, string> Ctx(params (string Key, string Value)[] items) =>
        items.ToDictionary(i => i.Key, i => i.Value, StringComparer.Ordinal);

    [Fact]
    public void Apply_Null_ReturnsEmpty()
    {
        Assert.Empty(AuditContextPolicy.Apply(null));
    }

    [Fact]
    public void Apply_UnknownKey_Dropped()
    {
        var result = AuditContextPolicy.Apply(Ctx(("vpnState", "Connected"), ("password", "x"), ("VPNSTATE", "y")));

        Assert.Equal(new KeyValuePair<string, string>("vpnState", "Connected"), Assert.Single(result));
    }

    [Theory]
    [InlineData("exitCode")]
    [InlineData("exceptionType")]
    [InlineData("vpnState")]
    [InlineData("confidence")]
    [InlineData("evidence")]
    [InlineData("networkGeneration")]
    [InlineData("vpnSessionGeneration")]
    [InlineData("mode")]
    [InlineData("killSwitch")]
    [InlineData("validUntilUtc")]
    [InlineData("latchCleared")]
    [InlineData("errors")]
    [InlineData("adds")]
    [InlineData("removes")]
    [InlineData("preexisting")]
    [InlineData("rejected")]
    [InlineData("exceptionId")]
    [InlineData("prefix")]
    [InlineData("interfaceGuid")]
    [InlineData("classification")]
    [InlineData("count")]
    [InlineData("reason")]
    [InlineData("remaining")]
    [InlineData("probeId")]
    [InlineData("kind")]
    [InlineData("result")]
    [InlineData("context")]
    [InlineData("callerSid")]
    [InlineData("operation")]
    [InlineData("runId")]
    [InlineData("sessionId")]
    [InlineData("clientPid")]
    public void Apply_DocumentedKey_Kept(string key)
    {
        var result = AuditContextPolicy.Apply(Ctx((key, "v")));

        Assert.Equal("v", result[key]);
    }

    [Fact]
    public void Apply_PercentAndNul_Stripped()
    {
        var result = AuditContextPolicy.Apply(Ctx(("reason", "a%s%n b\0c%%")));

        Assert.Equal("asn bc", result["reason"]);
    }

    [Fact]
    public void Apply_AddressSplitByPercentOrNul_IsStrippedBeforeMasking()
    {
        var result = AuditContextPolicy.Apply(Ctx(("reason", "gw 10.20.%30.40 and 192.168.1.\u00007")));

        Assert.Contains("10.20.x.x", result["reason"], StringComparison.Ordinal);
        Assert.Contains("192.168.x.x", result["reason"], StringComparison.Ordinal);
        Assert.DoesNotContain("10.20.30", result["reason"], StringComparison.Ordinal);
        Assert.DoesNotContain("192.168.1", result["reason"], StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("S-1-5-21-1111111111-2222222222-3333333333-1001")]
    [InlineData("S-1-12-1-1111111111-2222222222-3333333333-4444444444")]
    [InlineData("S-1-5-32-544")]
    public void Apply_CallerSidShapedLikeSid_KeptVerbatim(string sid)
    {
        var result = AuditContextPolicy.Apply(Ctx(("callerSid", sid)));

        Assert.Equal(sid, result["callerSid"]);
    }

    [Theory]
    [InlineData("S-1-5-21-1-2-3-1001 from 10.20.30.40")]
    [InlineData("user 10.20.30.40 token=abc123secret")]
    [InlineData("S-1-5-21-1-2-3-100%1")]
    [InlineData("S-1-")]
    [InlineData("")]
    public void Apply_CallerSidNotShapedLikeSid_IsSanitisedAndStripped(string value)
    {
        var result = AuditContextPolicy.Apply(Ctx(("callerSid", value)));

        var kept = result["callerSid"];
        Assert.DoesNotContain("10.20.30.40", kept, StringComparison.Ordinal);
        Assert.DoesNotContain("abc123secret", kept, StringComparison.Ordinal);
        Assert.DoesNotContain('%', kept);
    }

    [Fact]
    public void Apply_Ipv4InValue_Masked()
    {
        var result = AuditContextPolicy.Apply(Ctx(("reason", "gateway 10.20.30.40 unreachable")));

        Assert.DoesNotContain("10.20.30.40", result["reason"], StringComparison.Ordinal);
        Assert.Contains("10.20.x.x", result["reason"], StringComparison.Ordinal);
    }

    [Fact]
    public void Apply_SecretInValue_Redacted()
    {
        var result = AuditContextPolicy.Apply(Ctx(("reason", "token=abc123secret")));

        Assert.DoesNotContain("abc123secret", result["reason"], StringComparison.Ordinal);
    }

    [Fact]
    public void Apply_ManyLargeValues_TotalCappedAt8KiB()
    {
        var big = new string('a', 6000);

        var result = AuditContextPolicy.Apply(Ctx(("errors", big), ("reason", big), ("evidence", big)));

        var total = result.Sum(kv => kv.Key.Length + kv.Value.Length);
        Assert.Equal(8192, AuditContextPolicy.MaxContextChars);
        Assert.True(total <= AuditContextPolicy.MaxContextChars);
        Assert.Equal(big, result["errors"]);
        Assert.True(result["reason"].Length < big.Length);
        Assert.DoesNotContain("evidence", result.Keys);
    }

    [Fact]
    public void Apply_TruncationDoesNotSplitSurrogatePair()
    {
        var value = new string('a', AuditContextPolicy.MaxContextChars - "reason".Length - 1) + "\U0001F600";

        var result = AuditContextPolicy.Apply(Ctx(("reason", value)));

        Assert.False(char.IsHighSurrogate(result["reason"][^1]));
    }

    [Theory]
    [InlineData("callerSid")]
    [InlineData("sessionId")]
    [InlineData("clientPid")]
    public void IsCallerIdentity_IdentityKey_True(string key)
    {
        Assert.True(AuditContextPolicy.IsCallerIdentity(key));
    }

    [Theory]
    [InlineData("operation")]
    [InlineData("reason")]
    [InlineData("runId")]
    [InlineData("exceptionId")]
    [InlineData("CallerSid")]
    [InlineData("unknown")]
    public void IsCallerIdentity_OtherKey_False(string key)
    {
        Assert.False(AuditContextPolicy.IsCallerIdentity(key));
    }

    [Fact]
    public void IsCallerIdentity_EveryIdentityKeyIsAllowListedForJsonlButNeverRingVisible()
    {
        foreach (var key in new[] { "callerSid", "sessionId", "clientPid" })
        {
            Assert.Equal("v", AuditContextPolicy.Apply(Ctx((key, "v")))[key]);
            Assert.False(AuditContextPolicy.IsRingVisible(key));
        }
    }

    [Theory]
    [InlineData("vpnState")]
    [InlineData("probeId")]
    [InlineData("result")]
    [InlineData("count")]
    [InlineData("reason")]
    [InlineData("exceptionId")]
    public void IsRingVisible_UserVisibleKey_True(string key)
    {
        Assert.True(AuditContextPolicy.IsRingVisible(key));
    }

    [Theory]
    [InlineData("callerSid")]
    [InlineData("sessionId")]
    [InlineData("clientPid")]
    [InlineData("prefix")]
    [InlineData("interfaceGuid")]
    [InlineData("exceptionType")]
    [InlineData("runId")]
    [InlineData("unknown")]
    public void IsRingVisible_SensitiveOrUnknownKey_False(string key)
    {
        Assert.False(AuditContextPolicy.IsRingVisible(key));
    }
}
