namespace Ntm.Core.Browser;

public enum PolicyHive { Machine, User }

public sealed record EdgePolicyReport(
    PolicyHive Hive, bool KeyPresent, bool ProxySettingsPresent, string? ProxyMode, string? ProxyServer, bool LegacyProxyValuesPresent,
    bool? QuicAllowed, string? DnsOverHttpsMode, string? WebRtcIpHandlingPolicy, IReadOnlyList<string> Findings);

public enum BrowserCheck { NotExpected, Ok, ProxyNotConfigured, ProxyMismatch, LegacyPolicyConflict }
