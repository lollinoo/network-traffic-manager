using System.Globalization;
using System.Text;

namespace Ntm.Service.Audit;

// Builds the Event Log message: one header line plus one "key=value" line per context entry. The Application log is
// readable by every interactive user, so the caller identity keys are left out (they stay in the JSONL record that
// the "corr" id links to).
internal static class EventLogMessageFormatter
{
    // Well below the 31,839 character Event Log limit.
    internal const int MaxChars = 8 * 1024;

    internal static string Format(AuditRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);

        var policyId = Clean(record.PolicyId);
        var state = Clean(record.State);
        var sb = new StringBuilder();
        sb.Append("code=").Append(Clean(record.Code))
            .Append(" policy=").Append(policyId.Length > 0 ? policyId : "-")
            .Append('@').Append(record.PolicyRevision?.ToString(CultureInfo.InvariantCulture) ?? "-")
            .Append(" corr=").Append(Clean(record.CorrelationId))
            .Append(" ver=").Append(Clean(record.AgentVersion))
            .Append(" state=").Append(state.Length > 0 ? state : "-");

        foreach (var (key, value) in record.Context)
        {
            if (AuditContextPolicy.IsCallerIdentity(key))
            {
                continue;
            }

            sb.Append('\n').Append(Clean(key)).Append('=').Append(Clean(value));
        }

        if (record.Suppressed > 0)
        {
            sb.Append("\nsuppressed=").Append(record.Suppressed.ToString(CultureInfo.InvariantCulture));
        }

        if (sb.Length > MaxChars)
        {
            // Never end on half of a surrogate pair.
            sb.Length = char.IsHighSurrogate(sb[MaxChars - 1]) ? MaxChars - 1 : MaxChars;
        }

        return sb.ToString();
    }

    // Event Viewer treats %n as an insertion string (fe80::1%12 matches), a NUL truncates the message
    // and a line break inside a value would forge a context line.
    private static string Clean(string? value) =>
        value is null
            ? string.Empty
            : value.Replace("%", "％", StringComparison.Ordinal)
                .Replace("\0", string.Empty, StringComparison.Ordinal)
                .Replace("\r\n", " ", StringComparison.Ordinal)
                .Replace('\r', ' ')
                .Replace('\n', ' ');
}
