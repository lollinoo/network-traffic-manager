using System.Text.Json;
using Microsoft.Win32;
using Ntm.Core.Browser;

namespace Ntm.Windows.Browser;

// A registry value as read from the Edge policy key: its kind and the raw value (string for REG_SZ, int for REG_DWORD).
public readonly record struct RegValue(RegistryValueKind Kind, object? Value);

// Pure: Edge policy registry values -> EdgePolicyReport (FR-12). Never throws on malformed content.
public static class EdgePolicyParser
{
    private static readonly string[] LegacyProxyNames = ["ProxyMode", "ProxyServer", "ProxyPacUrl", "ProxyBypassList"];

    // The caller enumerated the key, so it exists: KeyPresent is always true here (the reader overrides it for a missing key).
    public static EdgePolicyReport Parse(PolicyHive hive, IReadOnlyDictionary<string, RegValue> values)
    {
        ArgumentNullException.ThrowIfNull(values);

        // Registry value names are case-insensitive.
        var byName = new Dictionary<string, RegValue>(values, StringComparer.OrdinalIgnoreCase);
        var findings = new List<string>();

        var proxySettings = String(byName, "ProxySettings", findings);
        var proxySettingsPresent = proxySettings is not null;
        string? proxyMode = null;
        string? proxyServer = null;
        var unparseable = false;
        if (proxySettings is not null)
        {
            unparseable = !TryReadProxySettings(proxySettings, out proxyMode, out proxyServer);
        }

        // Only existence matters for the legacy values; their type is still checked and reported.
        var legacyPresent = false;
        foreach (var name in LegacyProxyNames)
        {
            _ = String(byName, name, findings);
            legacyPresent |= byName.ContainsKey(name);
        }

        var quicAllowed = Dword(byName, "QuicAllowed", findings);
        var dnsOverHttpsMode = String(byName, "DnsOverHttpsMode", findings);
        var webRtc = String(byName, "WebRtcLocalhostIpHandling", findings) ?? String(byName, "WebRtcIPHandling", findings);

        if (unparseable)
        {
            findings.Add("EDGE_PROXY_SETTINGS_UNPARSEABLE");
        }

        if (proxySettingsPresent && legacyPresent)
        {
            findings.Add("EDGE_PROXY_POLICY_CONFLICT");
        }
        else if (legacyPresent)
        {
            findings.Add("EDGE_LEGACY_PROXY_ONLY");
        }
        else if (!proxySettingsPresent)
        {
            findings.Add("EDGE_PROXY_NOT_CONFIGURED");
        }

        return new EdgePolicyReport(
            hive, KeyPresent: true, proxySettingsPresent, proxyMode, proxyServer, legacyPresent,
            quicAllowed, dnsOverHttpsMode, webRtc, findings);
    }

    // ProxySettings is a JSON object; only string members ProxyMode/ProxyServer are taken, anything else is ignored.
    private static bool TryReadProxySettings(string json, out string? proxyMode, out string? proxyServer)
    {
        proxyMode = null;
        proxyServer = null;
        try
        {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            proxyMode = ReadString(document.RootElement, "ProxyMode");
            proxyServer = ReadString(document.RootElement, "ProxyServer");
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
        catch (ArgumentException)
        {
            // invalid UTF-16 (lone surrogate) cannot be transcoded
            return false;
        }
    }

    private static string? ReadString(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var property) && property.ValueKind == JsonValueKind.String ? property.GetString() : null;

    private static string? String(Dictionary<string, RegValue> values, string name, List<string> findings)
    {
        if (!values.TryGetValue(name, out var value))
        {
            return null;
        }

        if (value is { Kind: RegistryValueKind.String, Value: string text })
        {
            return text;
        }

        findings.Add("EDGE_VALUE_TYPE_MISMATCH:" + name);
        return null;
    }

    private static bool? Dword(Dictionary<string, RegValue> values, string name, List<string> findings)
    {
        if (!values.TryGetValue(name, out var value))
        {
            return null;
        }

        if (value is { Kind: RegistryValueKind.DWord, Value: int number })
        {
            return number != 0;
        }

        findings.Add("EDGE_VALUE_TYPE_MISMATCH:" + name);
        return null;
    }
}
