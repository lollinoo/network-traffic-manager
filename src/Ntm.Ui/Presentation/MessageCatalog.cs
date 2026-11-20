using System.Collections.Frozen;
using System.Globalization;
using Ntm.Ui.Resources;

namespace Ntm.Ui.Presentation;

// Maps a SPEC 11 status code, an IPC error code or a client-side code to an Italian message (texts: Resources/Strings.resx, key Code_<CODE>).
public static class MessageCatalog
{
    // The known set is closed on purpose: a code from the wire is never used to build a resource key.
    private static readonly FrozenDictionary<string, MessageSeverity> Severities = new Dictionary<string, MessageSeverity>(StringComparer.Ordinal)
    {
        ["OK"] = MessageSeverity.Info,
        ["VPN_STATE_UNKNOWN"] = MessageSeverity.Warning,
        ["POLICY_INVALID"] = MessageSeverity.Error,
        ["NO_APPROVAL"] = MessageSeverity.Info,
        ["ROUTE_CONFLICT"] = MessageSeverity.Error,
        ["ENFORCEMENT_SUSPECTED"] = MessageSeverity.Warning,
        ["PROXY_UNAVAILABLE"] = MessageSeverity.Warning,
        ["DNS_FAILURE"] = MessageSeverity.Warning,
        ["ROLLBACK_INCOMPLETE"] = MessageSeverity.Error,
        ["BAD_REQUEST"] = MessageSeverity.Error,
        ["UNSUPPORTED_VERSION"] = MessageSeverity.Error,
        ["UNKNOWN_OPERATION"] = MessageSeverity.Error,
        ["REQUEST_TOO_LARGE"] = MessageSeverity.Error,
        ["ACCESS_DENIED"] = MessageSeverity.Error,
        ["RATE_LIMITED"] = MessageSeverity.Info,
        ["BUSY"] = MessageSeverity.Warning,
        ["TIMEOUT"] = MessageSeverity.Warning,
        ["UNAVAILABLE"] = MessageSeverity.Warning,
        ["INTERNAL_ERROR"] = MessageSeverity.Error,
        ["CLIENT_NOT_INSTALLED"] = MessageSeverity.Error,
        ["CLIENT_NOT_RUNNING"] = MessageSeverity.Error,
        ["CLIENT_NOT_AUTHENTIC"] = MessageSeverity.Error,
        ["CLIENT_TIMEOUT"] = MessageSeverity.Warning,
        ["CLIENT_BUSY"] = MessageSeverity.Warning,
        ["CLIENT_BUSY_RETRY"] = MessageSeverity.Warning,
        ["CLIENT_PROTOCOL_MISMATCH"] = MessageSeverity.Error,
        ["CLIENT_SERVER_ERROR"] = MessageSeverity.Error,
        ["EXPORT_DONE"] = MessageSeverity.Info,
        ["EXPORT_FAILED"] = MessageSeverity.Error,
    }.ToFrozenDictionary(StringComparer.Ordinal);

    public static StatusMessage For(string code) => For(code, string.Empty);

    // detail fills {0} of messages that take one (EXPORT_FAILED, CLIENT_BUSY_RETRY); it is ignored by the others.
    public static StatusMessage For(string code, string detail)
    {
        ArgumentNullException.ThrowIfNull(code);
        ArgumentNullException.ThrowIfNull(detail);

        if (!Severities.TryGetValue(code, out var severity))
        {
            return Create(code, MessageSeverity.Warning, "Code_UNKNOWN", code);
        }

        return Create(code, severity, "Code_" + code, detail);
    }

    // Generic message for failures that carry no usable code; never includes exception text.
    internal static StatusMessage Unexpected() =>
        Create("UNEXPECTED_ERROR", MessageSeverity.Error, "Error_Unexpected", string.Empty);

    internal static string Text(string key) =>
        Strings.ResourceManager.GetString(key, Strings.Culture) ?? throw new InvalidOperationException("Missing UI string " + key);

    internal static string Format(string key, string argument)
    {
        var template = Text(key);
        return string.Format(CultureInfo.InvariantCulture, template, argument);
    }

    private static StatusMessage Create(string code, MessageSeverity severity, string key, string argument) =>
        new(code, severity, string.Concat(Text("Severity_" + severity), " ", Format(key, argument)));
}
