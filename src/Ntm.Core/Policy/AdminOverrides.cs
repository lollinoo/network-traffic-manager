namespace Ntm.Core.Policy;

// HKLM\SOFTWARE\Policies\CompanyX\NetworkTrafficManager: an absent key means no kill switch and a DiagnosticsOnly cap.
public sealed record AdminOverrides(bool KillSwitch, PolicyMode MaxMode)
{
    public static AdminOverrides Default { get; } = new(false, PolicyMode.DiagnosticsOnly);
}
