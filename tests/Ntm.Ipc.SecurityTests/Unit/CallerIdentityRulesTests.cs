using System.Security.Principal;
using Ntm.Service.Ipc;

namespace Ntm.Ipc.SecurityTests.Unit;

public class CallerIdentityRulesTests
{
    [Fact]
    public void IsAcceptable_Anonymous_Rejected()
    {
        Assert.False(CallerIdentityReader.IsAcceptable(true, TokenImpersonationLevel.Identification, 2, 2));
    }

    [Theory]
    [InlineData(TokenImpersonationLevel.None)]
    [InlineData(TokenImpersonationLevel.Anonymous)]
    public void IsAcceptable_BelowIdentification_Rejected(TokenImpersonationLevel level)
    {
        Assert.False(CallerIdentityReader.IsAcceptable(false, level, 2, 2));
    }

    [Theory]
    [InlineData(TokenImpersonationLevel.Identification)]
    [InlineData(TokenImpersonationLevel.Impersonation)]
    [InlineData(TokenImpersonationLevel.Delegation)]
    public void IsAcceptable_IdentificationOrAbove_SameInteractiveSession_Accepted(TokenImpersonationLevel level)
    {
        Assert.True(CallerIdentityReader.IsAcceptable(false, level, 2, 2));
    }

    [Fact]
    public void IsAcceptable_TokenSessionZero_Rejected()
    {
        Assert.False(CallerIdentityReader.IsAcceptable(false, TokenImpersonationLevel.Identification, 0, 0));
    }

    [Theory]
    [InlineData(2u, 3u)]
    [InlineData(3u, 2u)]
    [InlineData(1u, 0u)]
    [InlineData(2u, 0u)]
    public void IsAcceptable_SessionMismatch_Rejected(uint tokenSession, uint pipeSession)
    {
        Assert.False(CallerIdentityReader.IsAcceptable(false, TokenImpersonationLevel.Identification, tokenSession, pipeSession));
    }

    [Fact]
    public void IsAcceptable_UndefinedLevel_Rejected()
    {
        Assert.False(CallerIdentityReader.IsAcceptable(false, (TokenImpersonationLevel)99, 2, 2));
    }
}
