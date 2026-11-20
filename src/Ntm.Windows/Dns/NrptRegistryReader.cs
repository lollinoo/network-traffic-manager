using Microsoft.Win32;
using Ntm.Core.Inventory;

namespace Ntm.Windows.Dns;

// Read-only discovery of CONFIGURED NRPT rules (GPO and local registry). This is not the effective table: the effective view
// (CIM root/Microsoft/Windows/DNS) is deferred (D14).
public sealed class NrptRegistryReader
{
    private const string UnavailableCode = "NRPT_UNAVAILABLE";

    private readonly (NrptSource Source, string Path)[] _stores =
    [
        (NrptSource.GroupPolicy, @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig"),
        (NrptSource.Local, @"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig"),
    ];

    // Missing keys give no rules. A store that cannot be read, or a value that cannot be parsed, adds NRPT_UNAVAILABLE to
    // captureErrors; an unreadable store returns null ("not captured") so a diff never reads it as "every rule was removed".
    // Never throws.
    public IReadOnlyList<NrptRule>? Read(ICollection<string> captureErrors)
    {
        ArgumentNullException.ThrowIfNull(captureErrors);

        var rules = new List<NrptRule>();
        var incomplete = false;
        var unreadable = false;
        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            foreach (var (source, path) in _stores)
            {
                try
                {
                    incomplete |= ReadStore(hklm, source, path, rules);
                }
                catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException or ObjectDisposedException)
                {
                    unreadable = true;
                }
            }
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            unreadable = true;
        }

        if (unreadable || incomplete)
        {
            captureErrors.Add(UnavailableCode);
        }

        return unreadable ? null : rules;
    }

    // Returns true when at least one rule had unparsed values.
    private static bool ReadStore(RegistryKey hklm, NrptSource source, string path, List<NrptRule> rules)
    {
        using var store = hklm.OpenSubKey(path, writable: false);
        if (store is null)
        {
            return false;
        }

        var incomplete = false;
        foreach (var name in store.GetSubKeyNames())
        {
            // A rule can be removed between enumeration and open.
            using var key = store.OpenSubKey(name, writable: false);
            if (key is null)
            {
                continue;
            }

            var (rule, unparsed) = NrptRuleParser.Parse(
                source,
                key.GetValue("Name", null, RegistryValueOptions.DoNotExpandEnvironmentNames),
                key.GetValue("GenericDNSServers", null, RegistryValueOptions.DoNotExpandEnvironmentNames));
            incomplete |= unparsed;
            if (rule is not null)
            {
                rules.Add(rule);
            }
        }

        return incomplete;
    }
}
