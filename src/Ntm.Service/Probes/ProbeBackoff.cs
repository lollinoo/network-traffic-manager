namespace Ntm.Service.Probes;

internal static class ProbeBackoff
{
    // The exponent is capped well below overflow: the longest policy interval (3600 s) times 2^16 still fits in a TimeSpan.
    private const int HardExponentCap = 16;

    // Delay until a target's next run after n consecutive failures: interval x 2^min(n, maxExponent). A success resets n to 0.
    public static TimeSpan NextDelay(TimeSpan interval, int consecutiveFailures, int maxExponent)
    {
        var cap = Math.Clamp(maxExponent, 0, HardExponentCap);
        var exponent = Math.Clamp(consecutiveFailures, 0, cap);
        return TimeSpan.FromTicks(interval.Ticks << exponent);
    }
}
