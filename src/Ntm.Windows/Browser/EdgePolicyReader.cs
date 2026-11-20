using System.Security;
using Microsoft.Win32;
using Ntm.Core.Browser;
using Ntm.Core.Ports;

namespace Ntm.Windows.Browser;

// Read-only: Machine => HKLM (64-bit view), User => HKCU (only the CLI asks for it; in Session 0 HKCU is SYSTEM's hive).
public sealed class EdgePolicyReader : IEdgePolicyReader
{
    private const string EdgePolicyKey = @"SOFTWARE\Policies\Microsoft\Edge";

    private readonly string _subKey;

    public EdgePolicyReader()
        : this(EdgePolicyKey)
    {
    }

    // Test seam: reads the same layout from another key so tests never touch the real policy key.
    internal EdgePolicyReader(string subKey)
    {
        _subKey = subKey;
    }

    public EdgePolicyReport Read(PolicyHive hive)
    {
        var registryHive = hive switch
        {
            PolicyHive.Machine => RegistryHive.LocalMachine,
            PolicyHive.User => RegistryHive.CurrentUser,
            _ => throw new ArgumentOutOfRangeException(nameof(hive), hive, "Unknown policy hive."),
        };

        try
        {
            using var root = RegistryKey.OpenBaseKey(registryHive, RegistryView.Registry64);
            using var key = root.OpenSubKey(_subKey, writable: false);
            if (key is null)
            {
                return EdgePolicyParser.Parse(hive, new Dictionary<string, RegValue>()) with { KeyPresent = false };
            }

            var values = new Dictionary<string, RegValue>(StringComparer.OrdinalIgnoreCase);
            foreach (var name in key.GetValueNames())
            {
                values[name] = new RegValue(
                    key.GetValueKind(name),
                    key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames));
            }

            return EdgePolicyParser.Parse(hive, values);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            // Unreadable key (or a value removed mid-read): report it as a finding instead of failing the caller.
            return EdgePolicyParser.Parse(hive, new Dictionary<string, RegValue>())
                with { KeyPresent = false, Findings = ["EDGE_KEY_UNREADABLE"] };
        }
    }
}
