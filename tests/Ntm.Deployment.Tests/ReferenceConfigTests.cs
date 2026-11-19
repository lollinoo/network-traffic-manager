using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Ntm.Deployment.Tests;

public class ReferenceConfigTests
{
    private static readonly string[] AllowedSourceRanges = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"];

    [Fact]
    public void Edge_example_is_inert()
    {
        var path = RepoPaths.Combine("policies", "edge", "edge-proxysettings.example.json");

        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        var root = doc.RootElement;

        Assert.Equal("fixed_servers", root.GetProperty("ProxyMode").GetString());
        var server = root.GetProperty("ProxyServer").GetString()!;
        var host = server.Split(':')[0];
        Assert.EndsWith(".invalid", host, StringComparison.OrdinalIgnoreCase);
        Assert.False(IPAddress.TryParse(host, out _));
    }

    [Fact]
    public void Squid_example_is_inert()
    {
        var path = RepoPaths.Combine("docs", "reference", "squid-x-proxy.conf.example");
        var lines = File.ReadAllLines(path);
        var directives = lines
            .Select(l => l.Trim())
            .Where(l => l.Length > 0 && !l.StartsWith('#'))
            .ToList();

        Assert.Contains(lines, l => l.StartsWith('#') && l.Contains("INERT REFERENCE", StringComparison.Ordinal));
        Assert.Equal("http_access deny all", directives.Last(d => d.StartsWith("http_access ", StringComparison.Ordinal)));
        Assert.DoesNotContain(directives, d => d.StartsWith("ssl_bump", StringComparison.OrdinalIgnoreCase));

        var srcRanges = directives
            .Select(d => Regex.Match(d, @"^acl\s+\S+\s+src\s+(.+)$"))
            .Where(m => m.Success)
            .SelectMany(m => m.Groups[1].Value.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            .ToList();
        Assert.NotEmpty(srcRanges);
        Assert.All(srcRanges, r => Assert.Contains(r, AllowedSourceRanges));

        var domains = directives
            .Select(d => Regex.Match(d, @"^acl\s+\S+\s+dstdomain\s+(.+)$"))
            .Where(m => m.Success)
            .SelectMany(m => m.Groups[1].Value.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            .ToList();
        Assert.NotEmpty(domains);
        Assert.All(domains, d => Assert.EndsWith(".invalid", d, StringComparison.OrdinalIgnoreCase));
    }
}
