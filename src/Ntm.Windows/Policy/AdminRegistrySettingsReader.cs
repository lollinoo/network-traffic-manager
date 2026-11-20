using Microsoft.Win32;
using Ntm.Core.Policy;
using Ntm.Core.Ports;

namespace Ntm.Windows.Policy;

// Read-only view of the ADMX-managed HKLM overrides; the key is written by GPO only.
public sealed class AdminRegistrySettingsReader : IAdminOverridesSource
{
    private const string KeyPath = @"SOFTWARE\Policies\CompanyX\NetworkTrafficManager";

    public AdminOverrides Read()
    {
        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = hklm.OpenSubKey(KeyPath, writable: false);
            return key is null
                ? AdminOverrides.Default
                : Parse(key.GetValue("KillSwitch"), key.GetValue("MaxMode"));
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException or ObjectDisposedException)
        {
            return AdminOverrides.Default;
        }
    }

    // KillSwitch: DWORD 0 => off, every other value or type => on (fail closed). MaxMode: only the exact string raises the cap.
    public static AdminOverrides Parse(object? killSwitch, object? maxMode)
    {
        var kill = killSwitch is not null && killSwitch is not 0;
        var cap = maxMode is string s && string.Equals(s, "ApprovedRoutes", StringComparison.Ordinal)
            ? PolicyMode.ApprovedRoutes
            : PolicyMode.DiagnosticsOnly;
        return new AdminOverrides(kill, cap);
    }
}
