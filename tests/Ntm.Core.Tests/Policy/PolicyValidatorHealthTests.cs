using Ntm.Core.Inventory;
using Ntm.Core.Policy;

namespace Ntm.Core.Tests.Policy;

public class PolicyValidatorHealthTests
{
    private static readonly ProbeTargetDocument ValidHttps = new("probe-x", "X", "Https", "x.corp.example.invalid", 443, "/health",
        "Service", "Reachable", null);

    private static readonly BrowserPolicy NoProxy = new(true, false, null);
    private static readonly BrowserPolicy WithProxy = new(true, true, new ProxyEndpoint("proxy.corp.example.invalid", 8080));

    private static PolicyIssue Error(PolicyErrorCode code, string path) => new(code, IssueSeverity.Error, path);

    private static (HealthPolicy? Policy, List<PolicyIssue> Issues) Validate(HealthDocument? health, BrowserPolicy? browser)
    {
        var issues = new List<PolicyIssue>();
        var policy = PolicyValidator.ValidateHealth(health, browser, issues);
        return (policy, issues);
    }

    private static List<PolicyIssue> ValidateTarget(ProbeTargetDocument target, BrowserPolicy? browser = null)
        => Validate(new HealthDocument(60, 5, [target]), browser ?? NoProxy).Issues;

    // Replaces one string member of the valid Https target by its JSON name.
    private static ProbeTargetDocument With(string field, string? value) => field switch
    {
        "id" => ValidHttps with { Id = value },
        "owner" => ValidHttps with { Owner = value },
        "protocol" => ValidHttps with { Protocol = value },
        "host" => ValidHttps with { Host = value },
        "path" => ValidHttps with { Path = value },
        "context" => ValidHttps with { Context = value },
        "expect" => ValidHttps with { Expect = value },
        _ => throw new ArgumentOutOfRangeException(nameof(field)),
    };

    [Fact]
    public void ValidateHealth_MissingSection_NullAndMissingField()
    {
        var (policy, issues) = Validate(null, NoProxy);

        Assert.Null(policy);
        Assert.Equal(Error(PolicyErrorCode.MissingField, "/health"), Assert.Single(issues));
    }

    [Fact]
    public void ValidateHealth_ValidTarget_BuildsRecord()
    {
        var (policy, issues) = Validate(new HealthDocument(60, 5, [ValidHttps]), NoProxy);

        Assert.Empty(issues);
        Assert.NotNull(policy);
        Assert.Equal(60, policy.ProbeIntervalSeconds);
        Assert.Equal(5, policy.ProbeTimeoutSeconds);
        Assert.Equal(
            new ProbeTarget("probe-x", PrefixOwner.X, ProbeProtocol.Https, "x.corp.example.invalid", 443, "/health",
                ExecutionContextKind.Service, ProbeExpectation.Reachable, false),
            Assert.Single(policy.Targets));
    }

    [Fact]
    public void ValidateHealth_NoTargets_ValidAndEmpty()
    {
        var (policy, issues) = Validate(new HealthDocument(60, 5, []), NoProxy);

        Assert.Empty(issues);
        Assert.Empty(Assert.IsType<HealthPolicy>(policy).Targets);
    }

    [Fact]
    public void ValidateHealth_AbsentPathAndViaProxy_EmptyPathAndFalse()
    {
        var target = new ProbeTargetDocument("probe-y", "Y", "Tcp", "198.51.100.10", 443, null, "User", "Unreachable", null);

        var (policy, issues) = Validate(new HealthDocument(60, 5, [target]), NoProxy);

        Assert.Empty(issues);
        Assert.Equal(
            new ProbeTarget("probe-y", PrefixOwner.Y, ProbeProtocol.Tcp, "198.51.100.10", 443, "",
                ExecutionContextKind.User, ProbeExpectation.Unreachable, false),
            Assert.Single(Assert.IsType<HealthPolicy>(policy).Targets));
    }

    [Fact]
    public void ValidateHealth_MissingTargetsList_MissingField()
    {
        var (policy, issues) = Validate(new HealthDocument(60, 5, null), NoProxy);

        Assert.NotNull(policy);
        Assert.Equal(Error(PolicyErrorCode.MissingField, "/health/targets"), Assert.Single(issues));
    }

    [Fact]
    public void ValidateHealth_NullTargetElement_MissingField()
    {
        var (_, issues) = Validate(new HealthDocument(60, 5, [null!]), NoProxy);

        Assert.Equal(Error(PolicyErrorCode.MissingField, "/health/targets/0"), Assert.Single(issues));
    }

    // ---- ids ----

    [Theory]
    [InlineData("probe.x")]
    [InlineData("1probe")]
    [InlineData("probe x")]
    [InlineData("")]
    public void ValidateHealth_ProbeIdBadShape_IdInvalid(string id)
    {
        var issues = ValidateTarget(With("id", id));

        Assert.Equal(Error(PolicyErrorCode.IdInvalid, "/health/targets/0/id"), Assert.Single(issues));
    }

    [Fact]
    public void ValidateHealth_ProbeIdWithDot_IdInvalid()
    {
        var issues = ValidateTarget(ValidHttps with { Id = "x.corp.example.invalid" });

        Assert.Equal(Error(PolicyErrorCode.IdInvalid, "/health/targets/0/id"), Assert.Single(issues));
    }

    [Fact]
    public void ValidateHealth_DuplicateProbeId_DuplicateIdOnSecond()
    {
        var other = ValidHttps with { Host = "y.corp.example.invalid" };

        var (_, issues) = Validate(new HealthDocument(60, 5, [ValidHttps, other]), NoProxy);

        Assert.Equal(Error(PolicyErrorCode.DuplicateId, "/health/targets/1/id"), Assert.Single(issues));
    }

    // ---- required members and enums ----

    [Theory]
    [InlineData("id")]
    [InlineData("owner")]
    [InlineData("protocol")]
    [InlineData("host")]
    [InlineData("context")]
    [InlineData("expect")]
    public void ValidateHealth_RequiredMemberMissing_MissingField(string field)
    {
        var issues = ValidateTarget(With(field, null));

        Assert.Equal(Error(PolicyErrorCode.MissingField, $"/health/targets/0/{field}"), Assert.Single(issues));
    }

    [Fact]
    public void ValidateHealth_PortMissing_MissingField()
    {
        var issues = ValidateTarget(ValidHttps with { Port = null });

        Assert.Equal(Error(PolicyErrorCode.MissingField, "/health/targets/0/port"), Assert.Single(issues));
    }

    [Theory]
    [InlineData("owner", "Z")]
    [InlineData("owner", "x")]
    [InlineData("protocol", "https")]
    [InlineData("protocol", "Udp")]
    [InlineData("context", "Admin")]
    [InlineData("expect", "Maybe")]
    [InlineData("expect", "1")]
    public void ValidateHealth_UnknownEnumValue_UnknownValue(string field, string value)
    {
        var issues = ValidateTarget(With(field, value));

        Assert.Equal(Error(PolicyErrorCode.UnknownValue, $"/health/targets/0/{field}"), Assert.Single(issues));
    }

    // ---- host ----

    [Theory]
    [InlineData("http://x.corp.example.invalid")]
    [InlineData("x.corp.example.invalid/")]
    [InlineData("user@x.corp.example.invalid")]
    [InlineData("x.corp.example.invalid:443")]
    [InlineData("x corp.example.invalid")]
    [InlineData(" x.corp.example.invalid")]
    [InlineData("")]
    [InlineData("x..corp.example.invalid")]
    [InlineData(".corp.example.invalid")]
    [InlineData("x.corp.example.invalid.")]
    [InlineData("münchen.example.invalid")]
    [InlineData("::1")]
    [InlineData("[::1]")]
    [InlineData("300.1.1.1")]
    [InlineData("10.0.0")]
    [InlineData("010.0.0.1")]
    [InlineData("12345")]
    [InlineData("0x7f000001")]
    [InlineData("0X7F000001")]
    [InlineData("0x7f.0.0.1")]
    [InlineData("0177.0.0.1")]
    [InlineData("127.1")]
    [InlineData("2130706433")]
    public void ValidateHealth_HostNotHostnameOrIp_ProbeHostInvalid(string host)
    {
        var issues = ValidateTarget(ValidHttps with { Host = host });

        Assert.Equal(Error(PolicyErrorCode.ProbeHostInvalid, "/health/targets/0/host"), Assert.Single(issues));
    }

    [Fact]
    public void ValidateHealth_HostWithScheme_ProbeHostInvalid()
    {
        var issues = ValidateTarget(ValidHttps with { Host = "https://x.corp.example.invalid" });

        Assert.Equal(Error(PolicyErrorCode.ProbeHostInvalid, "/health/targets/0/host"), Assert.Single(issues));
    }

    [Fact]
    public void ValidateHealth_HostWithPath_ProbeHostInvalid()
    {
        var issues = ValidateTarget(ValidHttps with { Host = "x.corp.example.invalid/health" });

        Assert.Equal(Error(PolicyErrorCode.ProbeHostInvalid, "/health/targets/0/host"), Assert.Single(issues));
    }

    [Fact]
    public void ValidateHealth_HostLabelOf64Chars_ProbeHostInvalid()
    {
        var issues = ValidateTarget(ValidHttps with { Host = new string('a', 64) + ".example.invalid" });

        Assert.Equal(Error(PolicyErrorCode.ProbeHostInvalid, "/health/targets/0/host"), Assert.Single(issues));
    }

    [Fact]
    public void ValidateHealth_HostLongerThan253Chars_ProbeHostInvalid()
    {
        var label = new string('a', 60);
        var issues = ValidateTarget(ValidHttps with { Host = $"{label}.{label}.{label}.{label}.{label}.example" });

        Assert.Equal(Error(PolicyErrorCode.ProbeHostInvalid, "/health/targets/0/host"), Assert.Single(issues));
    }

    [Theory]
    [InlineData("x.corp.example.invalid")]
    [InlineData("localhost")]
    [InlineData("A-1.Example.invalid")]
    [InlineData("198.51.100.10")]
    [InlineData("0.0.0.0")]
    [InlineData("1x.example")]
    public void ValidateHealth_HostnameOrDottedQuad_Valid(string host)
    {
        Assert.Empty(ValidateTarget(ValidHttps with { Host = host }));
    }

    [Fact]
    public void ValidateHealth_HostLabelOf63Chars_Valid()
    {
        Assert.Empty(ValidateTarget(ValidHttps with { Host = new string('a', 63) + ".example.invalid" }));
    }

    // ---- port ----

    [Theory]
    [InlineData(-1)]
    [InlineData(65536)]
    public void ValidateHealth_PortOutsideRange_ProbePortInvalid(int port)
    {
        var issues = ValidateTarget(ValidHttps with { Port = port });

        Assert.Equal(Error(PolicyErrorCode.ProbePortInvalid, "/health/targets/0/port"), Assert.Single(issues));
    }

    [Fact]
    public void ValidateHealth_Port0_ProbePortInvalid()
    {
        var issues = ValidateTarget(ValidHttps with { Port = 0 });

        Assert.Equal(Error(PolicyErrorCode.ProbePortInvalid, "/health/targets/0/port"), Assert.Single(issues));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(65535)]
    public void ValidateHealth_PortAtBounds_Valid(int port)
    {
        Assert.Empty(ValidateTarget(ValidHttps with { Port = port }));
    }

    // ---- path ----

    [Theory]
    [InlineData("health")]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("/health#top")]
    [InlineData("/a/../b")]
    [InlineData("/a/..")]
    [InlineData("/a b")]
    [InlineData("/a\r\nHost: evil")]
    public void ValidateHealth_HttpsPathBad_ProbePathInvalid(string? path)
    {
        var issues = ValidateTarget(With("path", path));

        Assert.Equal(Error(PolicyErrorCode.ProbePathInvalid, "/health/targets/0/path"), Assert.Single(issues));
    }

    [Fact]
    public void ValidateHealth_PathWithQuery_ProbePathInvalid()
    {
        var issues = ValidateTarget(ValidHttps with { Path = "/health?token=1" });

        Assert.Equal(Error(PolicyErrorCode.ProbePathInvalid, "/health/targets/0/path"), Assert.Single(issues));
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/health")]
    [InlineData("/a/b-c_d.txt")]
    public void ValidateHealth_HttpsPathWellFormed_Valid(string path)
    {
        Assert.Empty(ValidateTarget(With("path", path)));
    }

    [Theory]
    [InlineData("Tcp")]
    [InlineData("Dns")]
    public void ValidateHealth_NonHttpsWithPath_ProbePathInvalid(string protocol)
    {
        var issues = ValidateTarget(ValidHttps with { Protocol = protocol });

        Assert.Equal(Error(PolicyErrorCode.ProbePathInvalid, "/health/targets/0/path"), Assert.Single(issues));
    }

    [Theory]
    [InlineData("Tcp", null)]
    [InlineData("Tcp", "")]
    [InlineData("Dns", null)]
    public void ValidateHealth_NonHttpsWithoutPath_Valid(string protocol, string? path)
    {
        Assert.Empty(ValidateTarget(ValidHttps with { Protocol = protocol, Path = path }));
    }

    [Fact]
    public void ValidateHealth_UnknownProtocolWithPath_OnlyUnknownValue()
    {
        var issues = ValidateTarget(ValidHttps with { Protocol = "Udp", Path = "x" });

        Assert.Equal(Error(PolicyErrorCode.UnknownValue, "/health/targets/0/protocol"), Assert.Single(issues));
    }

    // ---- viaProxy ----

    [Fact]
    public void ValidateHealth_ViaProxyWithoutEndpoint_ProbeProxyNotConfigured()
    {
        var issues = ValidateTarget(ValidHttps with { ViaProxy = true }, NoProxy);

        Assert.Equal(Error(PolicyErrorCode.ProbeProxyNotConfigured, "/health/targets/0/viaProxy"), Assert.Single(issues));
    }

    [Fact]
    public void ValidateHealth_ViaProxyWithoutBrowserPolicy_ProbeProxyNotConfigured()
    {
        var (_, issues) = Validate(new HealthDocument(60, 5, [ValidHttps with { ViaProxy = true }]), null);

        Assert.Equal(Error(PolicyErrorCode.ProbeProxyNotConfigured, "/health/targets/0/viaProxy"), Assert.Single(issues));
    }

    [Fact]
    public void ValidateHealth_ViaProxyOnTcpEvenWithEndpoint_ProbeProxyNotConfigured()
    {
        var target = ValidHttps with { Protocol = "Tcp", Path = null, ViaProxy = true };

        var issues = ValidateTarget(target, WithProxy);

        Assert.Equal(Error(PolicyErrorCode.ProbeProxyNotConfigured, "/health/targets/0/viaProxy"), Assert.Single(issues));
    }

    [Fact]
    public void ValidateHealth_ViaProxyHttpsWithEndpoint_ValidAndTrue()
    {
        var (policy, issues) = Validate(new HealthDocument(60, 5, [ValidHttps with { ViaProxy = true }]), WithProxy);

        Assert.Empty(issues);
        Assert.True(Assert.Single(Assert.IsType<HealthPolicy>(policy).Targets).ViaProxy);
    }

    [Fact]
    public void ValidateHealth_ViaProxyFalseWithoutEndpoint_Valid()
    {
        Assert.Empty(ValidateTarget(ValidHttps with { ViaProxy = false }, NoProxy));
    }

    // ---- interval and timeout ----

    [Theory]
    [InlineData(9)]
    [InlineData(3601)]
    [InlineData(0)]
    [InlineData(-60)]
    public void ValidateHealth_IntervalOutOfRange_ValueOutOfRange(int interval)
    {
        var (_, issues) = Validate(new HealthDocument(interval, 5, [ValidHttps]), NoProxy);

        Assert.Equal(Error(PolicyErrorCode.ValueOutOfRange, "/health/probeIntervalSeconds"), Assert.Single(issues));
    }

    [Theory]
    [InlineData(10)]
    [InlineData(3600)]
    public void ValidateHealth_IntervalAtBounds_Valid(int interval)
    {
        var (_, issues) = Validate(new HealthDocument(interval, 5, [ValidHttps]), NoProxy);

        Assert.Empty(issues);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(-1)]
    public void ValidateHealth_TimeoutOutOfRange_ValueOutOfRange(int timeout)
    {
        var (_, issues) = Validate(new HealthDocument(3600, timeout, [ValidHttps]), NoProxy);

        Assert.Equal(Error(PolicyErrorCode.ValueOutOfRange, "/health/probeTimeoutSeconds"), Assert.Single(issues));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(30)]
    public void ValidateHealth_TimeoutAtBounds_Valid(int timeout)
    {
        var (_, issues) = Validate(new HealthDocument(60, timeout, [ValidHttps]), NoProxy);

        Assert.Empty(issues);
    }

    [Fact]
    public void ValidateHealth_TimeoutNotLessThanInterval_ValueOutOfRange()
    {
        var (_, issues) = Validate(new HealthDocument(10, 10, [ValidHttps]), NoProxy);

        Assert.Equal(Error(PolicyErrorCode.ValueOutOfRange, "/health/probeTimeoutSeconds"), Assert.Single(issues));
    }

    [Fact]
    public void ValidateHealth_TimeoutOneBelowInterval_Valid()
    {
        var (_, issues) = Validate(new HealthDocument(10, 9, [ValidHttps]), NoProxy);

        Assert.Empty(issues);
    }

    [Fact]
    public void ValidateHealth_TimeoutAboveMaxAndAboveInterval_SingleIssue()
    {
        var (_, issues) = Validate(new HealthDocument(10, 40, [ValidHttps]), NoProxy);

        Assert.Equal(Error(PolicyErrorCode.ValueOutOfRange, "/health/probeTimeoutSeconds"), Assert.Single(issues));
    }

    [Fact]
    public void ValidateHealth_IntervalAndTimeoutMissing_MissingFieldForBoth()
    {
        var (policy, issues) = Validate(new HealthDocument(null, null, [ValidHttps]), NoProxy);

        Assert.NotNull(policy);
        Assert.Equal(
            [
                Error(PolicyErrorCode.MissingField, "/health/probeIntervalSeconds"),
                Error(PolicyErrorCode.MissingField, "/health/probeTimeoutSeconds"),
            ],
            issues);
    }

    // ---- reporting ----

    [Fact]
    public void ValidateHealth_SeveralBadTargets_ReportsEveryIssueAtItsOwnIndex()
    {
        var bad = ValidHttps with { Id = "ok-2", Host = "https://evil", Port = 0 };

        var (_, issues) = Validate(new HealthDocument(60, 5, [ValidHttps, bad]), NoProxy);

        Assert.Equal(
            [
                Error(PolicyErrorCode.ProbeHostInvalid, "/health/targets/1/host"),
                Error(PolicyErrorCode.ProbePortInvalid, "/health/targets/1/port"),
            ],
            issues);
    }

    [Fact]
    public void ValidateHealth_BadValues_IssuePathsNeverEchoValues()
    {
        var secret = ValidHttps with { Host = "https://secret-host.example", Path = "/secret?token=abc" };

        var issues = ValidateTarget(secret);

        Assert.NotEmpty(issues);
        Assert.All(issues, i => Assert.DoesNotContain("secret", i.Path, StringComparison.OrdinalIgnoreCase));
    }
}
