using Ntm.Ui.Ipc;

namespace Ntm.Ipc.SecurityTests.Unit;

public class ServiceSidTests
{
    [Fact]
    public void For_TrustedInstaller_MatchesKnownVector()
    {
        Assert.Equal("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", ServiceSid.For("TrustedInstaller"));
    }

    [Fact]
    public void For_NetworkTrafficManager_MatchesScShowSid()
    {
        // value printed once by the read-only "sc showsid NetworkTrafficManager"
        Assert.Equal("S-1-5-80-1135194531-3996569926-1080618511-3878239485-1035814149", ServiceSid.For("NetworkTrafficManager"));
    }

    [Theory]
    [InlineData("networktrafficmanager")]
    [InlineData("NETWORKTRAFFICMANAGER")]
    public void For_IsCaseInsensitive(string name)
    {
        Assert.Equal(ServiceSid.For("NetworkTrafficManager"), ServiceSid.For(name));
    }

    [Fact]
    public void For_DifferentNames_GiveDifferentSids()
    {
        Assert.NotEqual(ServiceSid.For("NetworkTrafficManager"), ServiceSid.For("NetworkTrafficManagerEvil"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void For_NullOrEmpty_Throws(string? name)
    {
        Assert.ThrowsAny<ArgumentException>(() => ServiceSid.For(name!));
    }
}
