namespace Ntm.Service.Hosting;

// Service-wide defaults; a policy value overrides one only where the policy defines the field.
internal sealed record ServiceOptions
{
    public TimeSpan ShutdownTimeout { get; init; } = TimeSpan.FromSeconds(15);

    public TimeSpan StopRollbackBudget { get; init; } = TimeSpan.FromSeconds(10);

    public TimeSpan ResumeDebounce { get; init; } = TimeSpan.FromSeconds(2);

    public TimeSpan VpnConfirmDelay { get; init; } = TimeSpan.FromSeconds(2);

    public TimeSpan PolicyPollInterval { get; init; } = TimeSpan.FromMinutes(5);

    // NFR-05: at most this many probes run at once.
    public int ProbeMaxConcurrency { get; init; } = 2;

    public TimeSpan ManualProbeMinInterval { get; init; } = TimeSpan.FromSeconds(30);

    public int ProbeBackoffMaxExponent { get; init; } = 4;

    public int RecentEventsCapacity { get; init; } = 500;

    public long LogQuotaBytes { get; init; } = 500L * 1024 * 1024;

    public TimeSpan ReloadReplyTimeout { get; init; } = TimeSpan.FromSeconds(4);
}
