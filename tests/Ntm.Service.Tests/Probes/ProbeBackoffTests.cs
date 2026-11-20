using Ntm.Service.Probes;

namespace Ntm.Service.Tests.Probes;

public class ProbeBackoffTests
{
    [Theory]
    [InlineData(0, 60)]
    [InlineData(1, 120)]
    [InlineData(2, 240)]
    [InlineData(3, 480)]
    [InlineData(4, 960)]
    public void NextDelay_UnderTheCap_DoublesPerConsecutiveFailure(int failures, int expectedSeconds)
    {
        var delay = ProbeBackoff.NextDelay(TimeSpan.FromSeconds(60), failures, 4);

        Assert.Equal(TimeSpan.FromSeconds(expectedSeconds), delay);
    }

    [Theory]
    [InlineData(5)]
    [InlineData(40)]
    [InlineData(int.MaxValue)]
    public void NextDelay_BeyondMaxExponent_StaysAtTheCap(int failures)
    {
        var delay = ProbeBackoff.NextDelay(TimeSpan.FromSeconds(60), failures, 4);

        Assert.Equal(TimeSpan.FromSeconds(960), delay);
    }

    [Fact]
    public void NextDelay_NegativeFailures_IsTheBaseInterval()
    {
        Assert.Equal(TimeSpan.FromSeconds(60), ProbeBackoff.NextDelay(TimeSpan.FromSeconds(60), -3, 4));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-2)]
    public void NextDelay_NoExponentAllowed_IsTheBaseInterval(int maxExponent)
    {
        Assert.Equal(TimeSpan.FromSeconds(60), ProbeBackoff.NextDelay(TimeSpan.FromSeconds(60), 9, maxExponent));
    }

    [Fact]
    public void NextDelay_HugeMaxExponent_IsClampedWithoutOverflow()
    {
        var delay = ProbeBackoff.NextDelay(TimeSpan.FromSeconds(3600), 1000, 1000);

        Assert.Equal(TimeSpan.FromSeconds(3600L * 65536), delay);
    }
}
