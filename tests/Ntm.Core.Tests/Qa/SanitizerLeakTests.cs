using System.Net;
using Ntm.Core.Net;
using Ntm.Core.Privacy;

namespace Ntm.Core.Tests.Qa;

// QA hardening for SPEC 13.2 / FR-13: nothing identifying may survive Sanitizer. Leak tests assert on what must be ABSENT
// from the output (unusual octets/labels/values are used so a substring match is conclusive).
public class SanitizerLeakTests
{
    private const string Redacted = "[REDACTED]";

    private static void AssertNoLeak(string output, params string[] secrets)
    {
        foreach (var secret in secrets)
        {
            Assert.DoesNotContain(secret, output, StringComparison.OrdinalIgnoreCase);
        }
    }

    // ---- Address ----------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("10.20.213.187", "10.20.x.x")]
    [InlineData("255.255.255.255", "255.255.x.x")]
    [InlineData("0.0.0.0", "0.0.x.x")]
    [InlineData("127.0.0.1", "127.0.x.x")]
    [InlineData("::1", "0:0:x::")]
    [InlineData("::", "0:0:x::")]
    [InlineData("2001:0DB8:85A3:0000:0000:8A2E:0370:7334", "2001:db8:x::")]
    [InlineData("FE80::ABCD:1", "fe80:0:x::")]
    [InlineData("fe80::1%12", "fe80:0:x::")]
    [InlineData("::FFFF:192.168.213.187", "192.168.x.x")]
    [InlineData("::ffff:c0a8:d5bb", "192.168.x.x")]
    [InlineData("0:0:0:0:0:ffff:10.20.213.187", "10.20.x.x")]
    [InlineData("64:ff9b::10.20.213.187", "64:ff9b:x::")]
    public void Address_EdgeAddresses_MaskedAtDocumentedGranularity(string address, string expected)
    {
        Assert.Equal(expected, Sanitizer.Address(IPAddress.Parse(address)));
    }

    [Theory]
    [InlineData("fe80::1%12")]
    [InlineData("fe80::1%7")]
    public void Address_Ipv6WithZone_NeverEmitsZoneId(string address)
    {
        var masked = Sanitizer.Address(IPAddress.Parse(address));

        Assert.DoesNotContain('%', masked);
    }

    [Fact]
    public void Address_Ipv4MappedAndPlainIpv4_YieldIdenticalOutput()
    {
        Assert.Equal(
            Sanitizer.Address(IPAddress.Parse("10.20.213.187")),
            Sanitizer.Address(IPAddress.Parse("10.20.213.187").MapToIPv6()));
    }

    [Theory]
    [InlineData("10.20.213.187")]
    [InlineData("2001:db8:85a3:1:2:3:4:5")]
    [InlineData("::ffff:10.20.213.187")]
    [InlineData("fe80::1%12")]
    public void Address_Output_IsFixedPointOfHostTextAndPrefix(string address)
    {
        var masked = Sanitizer.Address(IPAddress.Parse(address));

        Assert.Equal(masked, Sanitizer.Host(masked));
        Assert.Equal(masked, Sanitizer.Text(masked));
    }

    // ---- Prefix -----------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("10.20.213.187/32", "10.20.x.x/32")]
    [InlineData("10.20.213.0/24", "10.20.x.x/24")]
    [InlineData("10.0.0.0/8", "10.0.x.x/8")]
    [InlineData("2001:db8:85a3:1:2:3:4:5/128", "2001:db8:x::/128")]
    [InlineData("2001:db8:85a3::/64", "2001:db8:x::/64")]
    [InlineData("::/0", "0:0:x::/0")]
    public void Prefix_HostAndShortPrefixes_StillMasked(string prefix, string expected)
    {
        var masked = Sanitizer.Prefix(Cidr.Parse(prefix));

        Assert.Equal(expected, masked);
        Assert.Equal(masked, Sanitizer.Text(masked));
    }

    // ---- Host -------------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("SRV01.CORP.X.EXAMPLE", "*.X.EXAMPLE")]
    [InlineData("srv01.corp.x.example...", "*.x.example")]
    [InlineData("  srv01.corp.x.example.  ", "*.x.example")]
    [InlineData("a.b.c.d.e.f.g.example.org", "*.example.org")]
    [InlineData("srv01.corp.münchen.de", "*.münchen.de")]
    [InlineData("xn--srv-5qa.corp.xn--mnchen-3ya.de", "*.xn--mnchen-3ya.de")]
    [InlineData("сервер.корп.пример.рф", "*.пример.рф")]
    [InlineData("12345", "*")]
    [InlineData("localhost", "*")]
    public void Host_NamesWithCaseDotsAndIdn_KeepOnlyLastTwoLabels(string host, string expected)
    {
        Assert.Equal(expected, Sanitizer.Host(host));
    }

    [Theory]
    [InlineData("SRV01.CORP.X.EXAMPLE", "SRV01", "CORP")]
    [InlineData("srv01.corp.münchen.de", "srv01", "corp")]
    [InlineData("srv01.corp.x.example.", "srv01", "corp")]
    [InlineData("xn--srv-5qa.corp.xn--mnchen-3ya.de", "srv-5qa", "corp")]
    public void Host_LeadingLabels_NeverSurvive(string host, string hidden1, string hidden2)
    {
        AssertNoLeak(Sanitizer.Host(host), hidden1, hidden2);
    }

    [Theory]
    [InlineData("10.20.213.187")]
    [InlineData("  10.20.213.187.  ")]
    [InlineData("::ffff:10.20.213.187")]
    [InlineData("[::FFFF:10.20.213.187]")]
    [InlineData("::ffff:0a14:d5bb")]
    public void Host_Ipv4Literals_MaskedAsIpv4(string host)
    {
        var masked = Sanitizer.Host(host);

        Assert.Equal("10.20.x.x", masked);
    }

    [Theory]
    [InlineData("2001:DB8:85A3:1:2:3:4:5", "85a3")]
    [InlineData("[2001:db8:85a3::1]", "85a3")]
    [InlineData("fe80::abcd:1%12", "abcd")]
    [InlineData("[fe80::abcd:1%12]", "abcd")]
    public void Host_Ipv6Literals_MaskedWithoutZoneOrTail(string host, string hidden)
    {
        var masked = Sanitizer.Host(host);

        AssertNoLeak(masked, hidden, "%");
        Assert.EndsWith(":x::", masked, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("10.20.213.187:8443")]
    [InlineData("10.20.213.187/24")]
    [InlineData("[10.20.213.187]:8443")]
    public void Host_Ipv4WithPortOrLength_NeverLeaksHostOctets(string host)
    {
        var masked = Sanitizer.Host(host);

        AssertNoLeak(masked, "213", "187");
        Assert.StartsWith("10.20.x.x", masked, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(".")]
    [InlineData("...")]
    [InlineData("\t")]
    [InlineData(" . ")]
    public void Host_OnlyDotsOrWhitespace_ReturnsEmpty(string host)
    {
        Assert.Equal(string.Empty, Sanitizer.Host(host));
    }

    [Theory]
    [InlineData("SRV01.CORP.X.EXAMPLE.")]
    [InlineData("srv01.corp.münchen.de")]
    [InlineData("xn--srv-5qa.corp.xn--mnchen-3ya.de")]
    [InlineData("::ffff:10.20.213.187")]
    [InlineData("[fe80::abcd:1%12]")]
    [InlineData("  .  ")]
    [InlineData("a.b")]
    [InlineData("localhost.")]
    public void Host_SanitiseTwice_EqualsOnce(string host)
    {
        var once = Sanitizer.Host(host);

        Assert.Equal(once, Sanitizer.Host(once));
        Assert.Equal(once, Sanitizer.Text(once));
    }

    // ---- Text: addresses --------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("peer 10.20.213.187 up", "213", "187")]
    [InlineData("peer 010.020.213.187 up", "213", "187")]
    [InlineData("peer 10.20.213.187. next", "213", "187")]
    [InlineData("peer (10.20.213.187) next", "213", "187")]
    [InlineData("peer=10.20.213.187,10.20.214.188;", "213", "214")]
    [InlineData("peer 10.20.213.187/24 gw 10.20.213.1", "213", ".187")]
    [InlineData("https://10.20.213.187:8443/x", "213", "187")]
    [InlineData("::ffff:10.20.213.187 and ::FFFF:10.20.214.188", "213", "214")]
    [InlineData("::ffff:0a14:d5bb", "d5bb")]
    [InlineData("0:0:0:0:0:ffff:10.20.213.187", "213", "187")]
    public void Text_Ipv4InAnyShape_HidesLastTwoOctets(string text, params string[] hidden)
    {
        AssertNoLeak(Sanitizer.Text(text), hidden);
    }

    [Theory]
    [InlineData("peer 2001:db8:85a3:1:2:3:4:5 up", "85a3")]
    [InlineData("peer 2001:DB8:85A3::1 up", "85a3")]
    [InlineData("peer 2001:db8:85a3::/48 up", "85a3")]
    [InlineData("peer [2001:db8:85a3::1]:443 up", "85a3")]
    [InlineData("peer fe80::abcd:1%12 up", "abcd")]
    [InlineData("peer FE80::ABCD:1%eth0 up", "abcd")]
    [InlineData("peer 2001:db8:85a3:1:2:3:10.20.213.187 up", "85a3", "213")]
    [InlineData("peer 2001:db8:85a3::1.", "85a3")]
    [InlineData("Failed to connect to 2001:db8:85a3::1: connection refused", "85a3")]
    [InlineData("addr fe80::abcd:1:", "abcd")]
    [InlineData("addr 2001:db8:85a3:1:2:3:4:5: next", "85a3")]
    [InlineData("addr 1:2:3:4:5:6:7::", "3:4")]
    [InlineData("addr ::2:3:4:5:6:7:8", "3:4")]
    [InlineData("addr 2001:db8:85a3:aa:bb:cc:dd:ee", "85a3", "aa:bb")]
    [InlineData("addr 2001:db8:85a3:1:2:3:4:5:443 up", "85a3")]
    [InlineData("addr fe80::85a3:100:1a:2b:3c:4d:5e up", "85a3")]
    public void Text_Ipv6InAnyShape_HidesEverythingBeyondSlash32(string text, params string[] hidden)
    {
        AssertNoLeak(Sanitizer.Text(text), hidden);
    }

    [Theory]
    [InlineData("peer fe80::1%12 up", "fe80:0:x::")]
    [InlineData("peer 2001:DB8:85A3::1 up", "2001:db8:x::")]
    [InlineData("peer ::FFFF:10.20.213.187 up", "10.20.x.x")]
    [InlineData("peer ::ffff:0a14:d5bb up", "10.20.x.x")]
    [InlineData("peer 2001:db8:85a3::/48 up", "2001:db8:x::/48")]
    public void Text_Ipv6Variants_MaskedAtDocumentedGranularity(string text, string expectedFragment)
    {
        Assert.Contains(expectedFragment, Sanitizer.Text(text), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("dst_10.20.213.187 up", "213")]
    [InlineData("ip10.20.213.187 up", "213")]
    [InlineData("v6_2001:db8:85a3::1 up", "85a3")]
    [InlineData("Retrying...10.20.213.187", "213")]
    [InlineData("via .10.20.213.187", "213")]
    [InlineData("hop..10.20.213.187..next", "213")]
    public void Text_AddressGluedToWordCharacters_StillMasked(string text, string hidden)
    {
        AssertNoLeak(Sanitizer.Text(text), hidden);
    }

    // ---- Text: hostnames --------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("resolve SRV01.CORP.X.EXAMPLE failed", "SRV01", "CORP")]
    [InlineData("resolve srv01.corp.x.example. failed", "srv01", "corp")]
    [InlineData("resolve srv01.corp.x.example.: timeout", "srv01", "corp")]
    [InlineData("resolve srv01.corp.münchen.de failed", "srv01", "corp")]
    [InlineData("resolve xn--srv-5qa.corp.xn--mnchen-3ya.de failed", "srv-5qa", "corp")]
    [InlineData("resolve сервер.корп.пример.рф failed", "сервер", "корп")]
    [InlineData("resolve srv-01.corp-net.x.example:8443 failed", "srv-01", "corp-net")]
    [InlineData("resolve \"srv01.corp.x.example\" failed", "srv01", "corp")]
    [InlineData("resolve <srv01.corp.x.example> failed", "srv01", "corp")]
    [InlineData("srv01.corp.x.example,srv02.corp.x.example", "srv01", "srv02", "corp")]
    public void Text_Hostnames_LeadingLabelsNeverSurvive(string text, params string[] hidden)
    {
        AssertNoLeak(Sanitizer.Text(text), hidden);
    }

    [Fact]
    public void Text_TrailingDotHostname_KeepsSentenceDot()
    {
        Assert.Equal("resolve *.x.example. failed", Sanitizer.Text("resolve srv01.corp.x.example. failed"));
    }

    // ---- Text: URLs -------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("HTTPS://bob:p%40ss@Srv01.Corp.X.Example/a?b=sekret#frag", "bob", "p%40ss", "sekret", "frag", "srv01", "corp")]
    [InlineData("https://bob@srv01.corp.x.example/a", "bob", "srv01", "corp")]
    [InlineData("https://bob:pa@ss@srv01.corp.x.example/a", "bob", "pa@ss", "ss@", "srv01")]
    [InlineData("https://srv01.corp.x.example?token=zzz9", "zzz9", "srv01")]
    [InlineData("https://srv01.corp.x.example#access_token=zzz9", "zzz9", "srv01")]
    [InlineData("https://srv01.corp.x.example/a?email=a@b.example&n=7", "a@b", "n=7")]
    [InlineData("see (https://srv01.corp.x.example/a?q=sekret) now", "sekret", "srv01")]
    [InlineData("https://[2001:db8:85a3::1]:8443/a?q=sekret", "85a3", "sekret")]
    [InlineData("http://10.20.213.187/a?q=sekret", "213", "sekret")]
    [InlineData("wss://bob:pw@srv01.corp.x.example/ws?ticket=abc", "bob", "pw@", "abc", "srv01")]
    [InlineData("proxy http://bob:pw@10.20.213.187:3128 down", "bob", "pw@", "213", "187")]
    public void Text_Url_NoCredentialQueryFragmentOrFullHostSurvives(string text, params string[] hidden)
    {
        AssertNoLeak(Sanitizer.Text(text), hidden);
    }

    [Theory]
    [InlineData("https://srv01.corp.x.example/reset/token=abc123xyz/more", "abc123xyz")]
    [InlineData("https://srv01.corp.x.example/a;password=hunter2", "hunter2")]
    public void Text_SecretInUrlPath_IsRedacted(string text, string hidden)
    {
        AssertNoLeak(Sanitizer.Text(text), hidden);
    }

    [Theory]
    [InlineData("GET /api/items?id=42&user=sekret HTTP/1.1", "sekret", "id=42")]
    [InlineData("GET /api/items?sig=sekret", "sekret")]
    [InlineData("srv01.corp.x.example/api?q=sekret", "sekret", "srv01")]
    [InlineData("//srv01.corp.x.example/api?q=sekret", "sekret", "srv01")]
    public void Text_SchemelessUrlOrRequestTarget_QueryStringIsDropped(string text, params string[] hidden)
    {
        AssertNoLeak(Sanitizer.Text(text), hidden);
    }

    // ---- Text: secrets ----------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("PASSWORD=Zq9!x", "Zq9!x")]
    [InlineData("Password : Zq9x", "Zq9x")]
    [InlineData("api_key=Zq9x", "Zq9x")]
    [InlineData("access_token=Zq9x&state=1", "Zq9x")]
    [InlineData("refresh-token: Zq9x", "Zq9x")]
    [InlineData("X-Auth-Token: Zq9x", "Zq9x")]
    [InlineData("\"token\": \"Zq9x\"", "Zq9x")]
    [InlineData("'secret': 'Zq9x'", "Zq9x")]
    [InlineData("pwd=Zq9x;uid=7", "Zq9x")]
    [InlineData("Proxy-Authorization: Basic WnE5eDp5", "WnE5eDp5")]
    [InlineData("Authorization: NTLM TlRMTVNTUAAB", "TlRMTVNTUAAB")]
    [InlineData("Authorization: Negotiate YIIGxxZq9", "YIIGxxZq9")]
    [InlineData("Authorization: Bearer abc_def-ghi.jkl~mno+pqr/stu=", "abc_def", "stu=")]
    [InlineData("Bearer eyJhbGciOi.eyJzdWIiOiIxMjM0In0.c2ln_-x", "eyJzdWIi", "c2ln")]
    [InlineData("password=Pa(ss)w0rd!", "Pa(", "ss)", "w0rd")]
    [InlineData("password=abc,def", "abc", "def")]
    [InlineData("password=ab;cd", "ab", "cd")]
    [InlineData("secret=(Zq9x)", "Zq9x")]
    [InlineData("{\"password\":\"a\\\"b c\"}", "a\\", "b c")]
    [InlineData("{\"token\":\"x\\\\\\\"y z\"}", "y z")]
    [InlineData("pwd='it\\'s a b'", "s a b")]
    public void Text_Credentials_AreRedacted(string text, params string[] hidden)
    {
        var sanitized = Sanitizer.Text(text);

        AssertNoLeak(sanitized, hidden);
        Assert.Contains(Redacted, sanitized, StringComparison.Ordinal);
    }

    [Fact]
    public void Text_CookieHeaderWithCrlf_RedactsOnlyTheCookieLine()
    {
        var sanitized = Sanitizer.Text("Cookie: sid=Zq9x; theme=dark\r\nHost: ok\r\nSet-Cookie: a=Zq9y\r\n");

        AssertNoLeak(sanitized, "Zq9x", "Zq9y", "theme", "sid");
        Assert.Contains("Host: ok", sanitized, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("login passwd=Zq9x failed", "Zq9x")]
    [InlineData("login passphrase: Zq9x failed", "Zq9x")]
    public void Text_CommonPasswordSynonyms_AreRedacted(string text, string hidden)
    {
        AssertNoLeak(Sanitizer.Text(text), hidden);
    }

    // ---- Text: identities -------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("user CORP\\jdoe1 logged in", "jdoe1")]
    [InlineData("user corp\\jdoe1$ logged in", "jdoe1")]
    [InlineData("user CORP\\j.doe-1 logged in", "j.doe-1")]
    [InlineData("user (CORP\\jdoe1) logged in", "jdoe1")]
    [InlineData("user CORP\\\\jdoe1 logged in", "jdoe1")]
    [InlineData("user corp.local\\jdoe1 logged in", "jdoe1")]
    [InlineData("user jdoe1@corp.local logged in", "jdoe1")]
    [InlineData("user J.Doe+tag@Corp.Example.COM logged in", "J.Doe", "tag")]
    [InlineData("user <jdoe1@corp.local> logged in", "jdoe1")]
    [InlineData("mailto:jdoe1@corp.local", "jdoe1")]
    [InlineData("user jdöe1@corp.example logged in", "jdöe1")]
    [InlineData("user jdoe1@10.20.213.187 logged in", "jdoe1", "213")]
    [InlineData("user 1CORP\\jdoe1 logged in", "jdoe1")]
    [InlineData("user CORP\\John Smith logged in", "John", "Smith")]
    [InlineData("user CORP\\Mary Q Smith-Jones logged in", "Mary", "Smith")]
    [InlineData("user CORP\\jdoe1 CORP\\jdoe2 logged in", "jdoe1", "jdoe2")]
    [InlineData("user jdoe1@CONTOSO logged in", "jdoe1")]
    [InlineData("user .\\jdoe1 logged in", "jdoe1")]
    [InlineData("user .\\John Smith logged in", "John", "Smith")]
    [InlineData("user jdoe1@[10.20.213.187] logged in", "jdoe1", "213")]
    [InlineData("user jdoe1@[IPv6:2001:db8:85a3::1] logged in", "jdoe1", "85a3")]
    public void Text_UserNames_AreRedacted(string text, params string[] hidden)
    {
        AssertNoLeak(Sanitizer.Text(text), hidden);
    }

    [Theory]
    [InlineData("sid S-1-5-21-1004336348-1177238915-682003330-512 end", "1004336348", "682003330")]
    [InlineData("sid s-1-5-21-1004336348-1177238915-682003330-512 end", "1004336348")]
    [InlineData("sid (S-1-5-21-1004336348-1177238915-682003330) end", "1004336348")]
    [InlineData("sid S-1-5-21-1004336348-1177238915-682003330-1001, end", "1004336348")]
    [InlineData("sid S-1-5-21-1004336348-1177238915-682003330-1001-1002 end", "1004336348")]
    public void Text_DomainSids_AreRedacted(string text, params string[] hidden)
    {
        AssertNoLeak(Sanitizer.Text(text), hidden);
    }

    [Fact]
    public void Text_EntraIdUserSid_IsRedacted()
    {
        AssertNoLeak(Sanitizer.Text("sid S-1-12-1-1004336348-1177238915-682003330-512 end"), "1004336348", "1177238915");
    }

    [Theory]
    [InlineData("nic 00:1A:2B:3C:4D:5E up", "1A:2B:3C")]
    [InlineData("nic 00-1a-2b-3c-4d-5e up", "1a-2b-3c")]
    [InlineData("nic 001a.2b3c.4d5e up", "2b3c")]
    [InlineData("MAC:00-1A-2B-3C-4D-5E", "2B-3C")]
    [InlineData("mac:00:1a:2b:3c:4d:5e", "2b:3c")]
    [InlineData("Physical Address:00-1A-2B-3C-4D-5E", "2B-3C")]
    [InlineData("Physical Address:001a.2b3c.4d5e", "2b3c")]
    [InlineData("a-00:1a:2b:3c:4d:5e", "2b:3c")]
    [InlineData("eth0-00:1a:2b:3c:4d:5e", "2b:3c")]
    [InlineData("nic 00:1a:2b:3c:4d:5e.Done", "2b:3c")]
    [InlineData("nic 00-1A-2B-3C-4D-5E-Dell", "2B-3C")]
    public void Text_MacAddress_IsMasked(string text, string hidden)
    {
        AssertNoLeak(Sanitizer.Text(text), hidden);
    }

    // ---- Idempotence / null / robustness ----------------------------------------------------------------------------

    public static TheoryData<string> HostileCorpus() => new()
    {
        "HTTPS://bob:p%40ss@Srv01.Corp.X.Example/a?b=sekret#frag",
        "https://bob:pa@ss@srv01.corp.x.example/a",
        "GET /api/items?id=42&user=sekret HTTP/1.1",
        "fe80::abcd:1%12 FE80::ABCD:1%eth0 ::FFFF:10.20.213.187 ::ffff:0a14:d5bb",
        "2001:db8:85a3:1:2:3:10.20.213.187 [2001:db8:85a3::1]:443 2001:db8:85a3::/48",
        "SRV01.CORP.X.EXAMPLE. srv01.corp.münchen.de xn--srv-5qa.corp.xn--mnchen-3ya.de сервер.корп.пример.рф",
        "Proxy-Authorization: Basic WnE5eDp5\r\nCookie: a=b; c=d\r\nHost: srv01.corp.x.example\r\n",
        "user corp.local\\jdoe1 CORP\\\\jdoe1$ J.Doe+tag@Corp.Example.COM <a@b.c> mailto:x@y.example",
        "S-1-5-21-1-2-3-4 s-1-5-21-1-2-3 S-1-12-1-1-2-3-4 S-1-5-18",
        "dst_10.20.213.187 ip10.20.213.187 v6_2001:db8:85a3::1 10.20.213.187.",
        "nic 00:1A:2B:3C:4D:5E 00-1a-2b-3c-4d-5e 001a.2b3c.4d5e",
        "MAC:00-1A-2B-3C-4D-5E mac:00:1a:2b:3c:4d:5e a-00:1a:2b:3c:4d:5e 00:1a:2b:3c:4d:5e.Done",
        "connect 2001:db8:85a3::1: refused fe80::abcd:1: 1:2:3:4:5:6:7:: ::2:3:4:5:6:7:8 2001:db8:85a3:aa:bb:cc:dd:ee",
        "Retrying...10.20.213.187 via .10.20.213.187 1.2.3.4.5 5.10.20.213.187",
        "password=Pa(ss)w0rd! password=abc,def pwd=Zq9x;uid=7 {\"password\":\"a\\\"b c\"} pwd='it\\'s a b',x",
        "user .\\jdoe1 ..\\up jdoe1@[10.20.213.187] jdoe1@[IPv6:2001:db8::1] x@[ .\\",
        "[REDACTED] 10.20.x.x/16 2001:db8:x::/48 *.x.example fe80:0:x:: *",
        "token= password= Bearer Basic cookie: authorization:",
        "\u0000\u0001 \ud800 \udfff \uffff ... : :: ::: @ \\ \\\\ // :// a://",
    };

    [Theory]
    [MemberData(nameof(HostileCorpus))]
    public void Text_HostileInput_SanitiseTwiceEqualsOnce(string text)
    {
        var once = Sanitizer.Text(text);

        Assert.Equal(once, Sanitizer.Text(once));
    }

    [Theory]
    [MemberData(nameof(HostileCorpus))]
    public void Text_HostileInput_NeverThrowsAndNeverFailsClosed(string text)
    {
        var sanitized = Sanitizer.Text(text);

        Assert.NotNull(sanitized);
        Assert.NotEqual(Redacted, sanitized);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Host_NullOrEmpty_ReturnsEmpty(string? host)
    {
        Assert.Equal(string.Empty, Sanitizer.Host(host));
    }

    [Theory]
    [InlineData(" ")]
    [InlineData("   ")]
    [InlineData("\t\r\n")]
    public void Text_WhitespaceOnly_IsNotInventedIntoContent(string text)
    {
        Assert.Equal(text, Sanitizer.Text(text));
    }

    [Theory]
    [InlineData("10.20.213.187")]
    [InlineData("2001:db8:85a3::1")]
    [InlineData("::ffff:10.20.213.187")]
    [InlineData("srv01.corp.x.example")]
    public void MaskingFamily_AddressHostAndText_AgreeOnTheSameInput(string literal)
    {
        var viaHost = Sanitizer.Host(literal);
        var viaText = Sanitizer.Text(literal);

        Assert.Equal(viaHost, viaText);
    }
}
