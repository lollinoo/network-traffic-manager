using System.Net;
using Ntm.Core.Net;
using Ntm.Core.Privacy;

namespace Ntm.Core.Tests.Privacy;

public class SanitizerTests
{
    [Fact]
    public void Address_Null_ReturnsEmpty()
    {
        Assert.Equal(string.Empty, Sanitizer.Address(null));
    }

    [Theory]
    [InlineData("10.20.30.40", "10.20.x.x")]
    [InlineData("192.168.1.1", "192.168.x.x")]
    [InlineData("2001:db8:abcd:1::5", "2001:db8:x::")]
    [InlineData("fe80::1", "fe80:0:x::")]
    [InlineData("::ffff:10.20.30.40", "10.20.x.x")]
    public void Address_Ip_MasksToFirstOctetsOrSlash32(string address, string expected)
    {
        Assert.Equal(expected, Sanitizer.Address(IPAddress.Parse(address)));
    }

    [Theory]
    [InlineData("10.20.30.0/24", "10.20.x.x/24")]
    [InlineData("0.0.0.0/0", "0.0.x.x/0")]
    [InlineData("2001:db8:abcd::/48", "2001:db8:x::/48")]
    public void Prefix_Cidr_MasksNetworkAndKeepsLength(string prefix, string expected)
    {
        Assert.Equal(expected, Sanitizer.Prefix(Cidr.Parse(prefix)));
    }

    [Fact]
    public void Prefix_DefaultCidr_ReturnsEmpty()
    {
        Assert.Equal(string.Empty, Sanitizer.Prefix(default));
    }

    [Theory]
    [InlineData(null, "")]
    [InlineData("", "")]
    [InlineData("   ", "")]
    [InlineData("srv01.corp.x.example", "*.x.example")]
    [InlineData("SRV01.Corp.X.Example.", "*.X.Example")]
    [InlineData("x.example", "*.x.example")]
    [InlineData("*.x.example", "*.x.example")]
    [InlineData("server01", "*")]
    [InlineData("10.20.30.40", "10.20.x.x")]
    [InlineData("10.20.x.x", "10.20.x.x")]
    [InlineData("[2001:db8:1::5]", "2001:db8:x::")]
    [InlineData("2001:db8:x::", "2001:db8:x::")]
    [InlineData("10.20.30.40:8443", "10.20.x.x:8443")]
    [InlineData("10.20.30.40/24", "10.20.x.x/24")]
    [InlineData("[10.20.30.40]:8443", "10.20.x.x:8443")]
    [InlineData("10.20.x.x:8443", "10.20.x.x:8443")]
    [InlineData("srv01.corp.x.example:8443", "*.x.example:8443")]
    public void Host_Input_KeepsLastTwoLabelsOrMasksAddress(string? host, string expected)
    {
        Assert.Equal(expected, Sanitizer.Host(host));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Text_NullOrEmpty_ReturnsEmpty(string? text)
    {
        Assert.Equal(string.Empty, Sanitizer.Text(text));
    }

    [Theory]
    [InlineData("GET https://api.x.example/v1/items?id=42&sig=abc#top done", "GET https://*.x.example/v1/items done")]
    [InlineData("see https://api.x.example/v1#frag", "see https://*.x.example/v1")]
    [InlineData("ftp://admin:p%40ss@files.x.example/pub", "ftp://*.x.example/pub")]
    [InlineData("http://u:pw@x.example:8080/a?b=c", "http://x.example:8080/a")]
    [InlineData("GET /api/items?id=42&user=sekret HTTP/1.1", "GET /api/items HTTP/1.1")]
    [InlineData("srv01.corp.x.example/api?q=sekret", "*.x.example/api")]
    [InlineData("is it ok? \\\\?\\C:\\Windows", "is it ok? \\\\?\\C:\\Windows")]
    public void Text_Url_RemovesUserinfoQueryAndFragment(string text, string expected)
    {
        Assert.Equal(expected, Sanitizer.Text(text));
    }

    [Theory]
    [InlineData("sent Bearer eyJhbGciOi.payload.sig ok", "sent Bearer [REDACTED] ok")]
    [InlineData("hdr bearer abc123XYZ", "hdr bearer [REDACTED]")]
    [InlineData("hdr Basic dXNlcjpwYXNz", "hdr Basic [REDACTED]")]
    [InlineData("Authorization: Bearer abc.def.ghi", "Authorization: [REDACTED]")]
    [InlineData("authorization=Basic dXNlcjpwYXNz", "authorization=[REDACTED]")]
    public void Text_BearerAndBasic_RedactsCredential(string text, string expected)
    {
        Assert.Equal(expected, Sanitizer.Text(text));
    }

    [Theory]
    [InlineData("Cookie: sid=abc123; theme=dark", "Cookie: [REDACTED]")]
    [InlineData("Set-Cookie: sid=abc123; Path=/; HttpOnly\nnext", "Set-Cookie: [REDACTED]\nnext")]
    public void Text_Cookie_RedactsWholeHeaderValue(string text, string expected)
    {
        Assert.Equal(expected, Sanitizer.Text(text));
    }

    [Theory]
    [InlineData("login password=hunter2 failed", "login password=[REDACTED] failed")]
    [InlineData("PWD: s3cr3t!", "PWD: [REDACTED]")]
    [InlineData("token=abc123&x=1", "token=[REDACTED]&x=1")]
    [InlineData("client_secret = zzz", "client_secret = [REDACTED]")]
    [InlineData("x-api-key: 0123456789", "x-api-key: [REDACTED]")]
    [InlineData("pwd='my pass word' next", "pwd=[REDACTED] next")]
    [InlineData("login passwd=zzz failed", "login passwd=[REDACTED] failed")]
    [InlineData("passphrase: zzz", "passphrase: [REDACTED]")]
    [InlineData("{\"password\":\"p w\",\"user\":\"u\"}", "{\"password\":[REDACTED],\"user\":\"u\"}")]
    public void Text_SecretKeyValue_RedactsValue(string text, string expected)
    {
        Assert.Equal(expected, Sanitizer.Text(text));
    }

    [Theory]
    [InlineData("mail bob@corp.example.com sent", "mail [REDACTED] sent")]
    [InlineData("upn jdoe@corp.local ok", "upn [REDACTED] ok")]
    [InlineData("user CORP\\jdoe logged in", "user [REDACTED] logged in")]
    [InlineData("owner S-1-5-21-1004336348-1177238915-682003330-512 set", "owner [REDACTED] set")]
    [InlineData("owner S-1-12-1-1004336348-1177238915-682003330-512 set", "owner [REDACTED] set")]
    [InlineData("user corp.local\\jdoe1 logged in", "user [REDACTED] logged in")]
    [InlineData("user 1CORP\\jdoe logged in", "user [REDACTED] logged in")]
    [InlineData("user CORP\\John Smith logged in", "user [REDACTED] logged in")]
    [InlineData("user CORP\\jdoe1 CORP\\jdoe2 ok", "user [REDACTED] [REDACTED] ok")]
    [InlineData("upn jdoe@CONTOSO ok", "upn [REDACTED] ok")]
    public void Text_Identity_RedactsEmailUpnDomainUserAndSid(string text, string expected)
    {
        Assert.Equal(expected, Sanitizer.Text(text));
    }

    [Theory]
    [InlineData("service S-1-5-18 ran")]
    [InlineData("path C:\\Windows\\System32\\drivers\\etc ok")]
    [InlineData("unc \\\\server\\share\\file ok")]
    [InlineData("time 12:34:56 std::string")]
    [InlineData("guid {12345678-1234-1234-1234-123456789abc} ok")]
    [InlineData("mac fragment 00:1A:2B:3C:4D lines 00:1A:2B:3C:4D:5E:6F")]
    public void Text_NonSensitiveLookalikes_AreUnchanged(string text)
    {
        Assert.Equal(text, Sanitizer.Text(text));
    }

    // Lead decision: a MAC address is a device identifier (colon, hyphen and Cisco-dot forms).
    [Theory]
    [InlineData("nic 00:1A:2B:3C:4D:5E up", "nic [REDACTED] up")]
    [InlineData("nic 00-1a-2b-3c-4d-5e up", "nic [REDACTED] up")]
    [InlineData("nic 001a.2b3c.4d5e up", "nic [REDACTED] up")]
    [InlineData("mac=00:1A:2B:3C:4D:5E.", "mac=[REDACTED].")]
    public void Text_MacAddress_IsRedacted(string text, string expected)
    {
        Assert.Equal(expected, Sanitizer.Text(text));
    }

    [Theory]
    [InlineData("peer 10.20.30.40 dropped", "peer 10.20.x.x dropped")]
    [InlineData("route 10.1.0.0/16 via 192.168.1.1.", "route 10.1.x.x/16 via 192.168.x.x.")]
    [InlineData("tcp 10.20.30.40:8443 open", "tcp 10.20.x.x:8443 open")]
    [InlineData("peer 2001:db8:1:2::5 up", "peer 2001:db8:x:: up")]
    [InlineData("addr [2001:db8::1]:443 ok", "addr [2001:db8:x::]:443 ok")]
    [InlineData("mapped ::ffff:10.20.30.40 up", "mapped 10.20.x.x up")]
    [InlineData("resolve srv01.corp.x.example:8443 failed", "resolve *.x.example:8443 failed")]
    [InlineData("a.b.c.d.example.org and x.example stay", "*.example.org and x.example stay")]
    [InlineData("dst_10.20.30.40 ip10.20.30.40 up", "dst_10.20.x.x ip10.20.x.x up")]
    [InlineData("v6_2001:db8:1::5 up", "v6_2001:db8:x:: up")]
    public void Text_IpAndHostLiterals_AreMasked(string text, string expected)
    {
        Assert.Equal(expected, Sanitizer.Text(text));
    }

    [Theory]
    [InlineData("GET https://u:p@api.x.example/v1?token=abc#f Authorization: Bearer abc.def password=hunter2")]
    [InlineData("Cookie: a=b; c=d\nuser CORP\\jdoe bob@corp.local S-1-5-21-1-2-3-4")]
    [InlineData("dns 10.20.30.40 2001:db8:1::5 fe80::1 ::ffff:10.1.2.3 srv.corp.x.example [::1]:80")]
    [InlineData("Bearer  tok  Basic x pwd='a b' {\"secret\": \"s\"} key: v token: Bearer q")]
    [InlineData("already [REDACTED] 10.20.x.x 2001:db8:x:: *.x.example x.example")]
    [InlineData("1.2.3.4.5 ::: : :: 999.1.1.1 a.b a..b .x.y.z. @ a@ @b")]
    [InlineData("Basic ::1 Bearer 2001:db8::1 ssh bob@::1 bob@10.1.2.3")]
    public void Text_AnyInput_IsIdempotent(string text)
    {
        var once = Sanitizer.Text(text);

        Assert.Equal(once, Sanitizer.Text(once));
    }

    [Theory]
    [InlineData("srv01.corp.x.example")]
    [InlineData("10.20.30.40")]
    [InlineData("2001:db8::1")]
    [InlineData("server01")]
    public void Host_AnyInput_IsIdempotent(string host)
    {
        var once = Sanitizer.Host(host);

        Assert.Equal(once, Sanitizer.Host(once));
    }

    [Theory]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 5000)]
    [InlineData("a.", 20000)]
    [InlineData("a@", 20000)]
    [InlineData("1:", 20000)]
    [InlineData("1.", 20000)]
    [InlineData("password", 20000)]
    [InlineData("http://", 20000)]
    [InlineData("A\\", 20000)]
    [InlineData("a.b\\", 20000)]
    [InlineData("a\\B ", 20000)]
    [InlineData("a?b ", 20000)]
    [InlineData("00-1a-", 20000)]
    [InlineData("001a.", 20000)]
    public void Text_LongPathologicalInput_FinishesWithoutFailingClosed(string unit, int repeat)
    {
        var text = string.Concat(Enumerable.Repeat(unit, repeat));

        var sanitized = Sanitizer.Text(text);

        Assert.NotEqual("[REDACTED]", sanitized);
    }
}
