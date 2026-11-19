namespace Ntm.Contracts.Dto;

public sealed record ReloadPolicyResultDto
{
    public required bool Accepted { get; init; }

    public required NtmStatusCode Code { get; init; }

    public long? PolicyRevision { get; init; }
}
