using System.Net;
using Ntm.Core.Inventory;
using Ntm.Windows.Dns;

namespace Ntm.Windows.IntegrationTests.Dns;

public class NrptRuleParserTests
{
    [Fact]
    public void Parse_MultiSzName_ReturnsEveryNamespace()
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.GroupPolicy, new[] { ".corp.example", ".lab.example" }, "10.1.2.3");

        Assert.False(unparsed);
        Assert.NotNull(rule);
        Assert.Equal([".corp.example", ".lab.example"], rule.Namespaces);
        Assert.Equal([IPAddress.Parse("10.1.2.3")], rule.Servers);
        Assert.Equal(NrptSource.GroupPolicy, rule.Source);
    }

    [Fact]
    public void Parse_SzName_ReturnsSingleNamespace()
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.Local, ".corp.example", "10.1.2.3");

        Assert.False(unparsed);
        Assert.Equal([".corp.example"], rule!.Namespaces);
        Assert.Equal(NrptSource.Local, rule.Source);
    }

    [Fact]
    public void Parse_SemicolonSeparatedServers_ParsesIpv4AndIpv6InOrder()
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.GroupPolicy, ".corp.example", "10.1.2.3;fd00::53; 10.9.9.9");

        Assert.False(unparsed);
        Assert.Equal([IPAddress.Parse("10.1.2.3"), IPAddress.Parse("fd00::53"), IPAddress.Parse("10.9.9.9")], rule!.Servers);
    }

    [Fact]
    public void Parse_BadServerEntry_FlagsUnparsedAndKeepsGoodServers()
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.GroupPolicy, ".corp.example", "10.1.2.3;not-an-ip;10.4.5.6");

        Assert.True(unparsed);
        Assert.Equal([IPAddress.Parse("10.1.2.3"), IPAddress.Parse("10.4.5.6")], rule!.Servers);
    }

    [Theory]
    [InlineData("1")]
    [InlineData("10.1")]
    [InlineData("10.1.2.300")]
    public void Parse_ShortOrOutOfRangeIpv4_IsNotAccepted(string server)
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.Local, ".corp.example", server);

        Assert.True(unparsed);
        Assert.Empty(rule!.Servers);
    }

    [Fact]
    public void Parse_SwappedValueTypes_AreTolerated()
    {
        // Name as REG_SZ already covered; here servers arrive as REG_MULTI_SZ, one entry still ";"-joined.
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.Local, ".corp.example", new[] { "10.1.2.3;10.1.2.4", "10.1.2.5" });

        Assert.False(unparsed);
        Assert.Equal(3, rule!.Servers.Count);
    }

    [Fact]
    public void Parse_NoServersValue_ReturnsRuleWithoutServers()
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.GroupPolicy, ".exempt.example", null);

        Assert.False(unparsed);
        Assert.Empty(rule!.Servers);
        Assert.Equal([".exempt.example"], rule.Namespaces);
    }

    [Theory]
    [InlineData(42)]
    [InlineData(new byte[] { 1, 2, 3 })]
    public void Parse_UnexpectedNameType_ReturnsNoRuleAndFlagsUnparsed(object name)
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.Local, name, "10.1.2.3");

        Assert.Null(rule);
        Assert.True(unparsed);
    }

    [Fact]
    public void Parse_UnexpectedServersType_FlagsUnparsedAndKeepsRule()
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.Local, ".corp.example", 7);

        Assert.True(unparsed);
        Assert.NotNull(rule);
        Assert.Empty(rule.Servers);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    public void Parse_MissingOrBlankName_ReturnsNoRuleAndFlagsUnparsed(string? name)
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.GroupPolicy, name, "10.1.2.3");

        Assert.Null(rule);
        Assert.True(unparsed);
    }

    [Fact]
    public void Parse_BlankEntriesInMultiSzName_AreSkippedWithoutFlag()
    {
        var (rule, unparsed) = NrptRuleParser.Parse(NrptSource.Local, new[] { ".a.example", "", " " }, null);

        Assert.False(unparsed);
        Assert.Equal([".a.example"], rule!.Namespaces);
    }
}
