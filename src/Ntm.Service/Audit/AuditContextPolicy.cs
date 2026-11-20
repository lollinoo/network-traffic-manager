using System.Buffers;
using System.Collections.Frozen;
using Ntm.Core.Privacy;

namespace Ntm.Service.Audit;

// Minimal-context policy (SPEC 15.1, T23): only allowlisted keys survive, '%' and NUL are removed (Event Log
// format-string and C-string hazards), values are then sanitised and the whole context is capped at 8 KiB.
// callerSid, sessionId and clientPid (the caller identity) are forensic fields of the JSONL file only (ProgramData
// logs, admin/service ACL): the SID is kept verbatim (a sanitised SID would not identify the caller), and none of
// the three reaches the ring or the Application Event Log, which every interactive user can read.
internal static class AuditContextPolicy
{
    // Cap on the summed length of all kept keys and values, in UTF-16 chars.
    internal const int MaxContextChars = 8192;

    private const string CallerSidKey = "callerSid";

    private static readonly SearchValues<char> SidChars = SearchValues.Create("0123456789-");

    private static readonly FrozenSet<string> CallerIdentity = new[]
    {
        CallerSidKey, "sessionId", "clientPid",
    }.ToFrozenSet(StringComparer.Ordinal);

    // Keys the recent-events ring may show to every local user (T23: no SIDs, prefixes, GUIDs or exception types).
    private static readonly FrozenSet<string> RingVisible = new[]
    {
        "vpnState", "probeId", "result", "count", "reason", "exceptionId",
    }.ToFrozenSet(StringComparer.Ordinal);

    private static readonly FrozenSet<string> Allowed = RingVisible.Concat(new[]
    {
        "exitCode", "exceptionType", "confidence", "evidence", "networkGeneration", "vpnSessionGeneration",
        "mode", "killSwitch", "validUntilUtc", "latchCleared", "errors", "adds", "removes", "preexisting",
        "rejected", "prefix", "interfaceGuid", "classification", "remaining", "kind", "context",
        "operation", "runId",
    }).Concat(CallerIdentity).ToFrozenSet(StringComparer.Ordinal);

    public static bool IsRingVisible(string key) => RingVisible.Contains(key);

    // Keys that identify the caller: JSONL only, never the Event Log, the ring or an IPC output.
    public static bool IsCallerIdentity(string key) => CallerIdentity.Contains(key);

    public static IReadOnlyDictionary<string, string> Apply(IReadOnlyDictionary<string, string>? context)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        if (context is null)
        {
            return result;
        }

        var budget = MaxContextChars;
        foreach (var (key, raw) in context)
        {
            if (!Allowed.Contains(key))
            {
                continue;
            }

            var room = budget - key.Length;
            if (room < 0)
            {
                continue;
            }

            // Strip first: sanitising first would let '%'/NUL-split addresses slip through and be rejoined by the strip.
            var stripped = Strip(raw);
            var value = key == CallerSidKey && IsSid(stripped) ? stripped : Sanitizer.Text(stripped);
            if (value.Length > room)
            {
                // Do not leave half of a surrogate pair at the cut.
                var cut = room > 0 && char.IsHighSurrogate(value[room - 1]) ? room - 1 : room;
                value = value[..cut];
            }

            result[key] = value;
            budget -= key.Length + value.Length;
        }

        return result;
    }

    // Only a string of the form S-1-<digits and dashes> bypasses the sanitiser; anything else is sanitised as usual.
    private static bool IsSid(string? value) =>
        value is { Length: > 4 and <= 184 } && value.StartsWith("S-1-", StringComparison.Ordinal) && value.AsSpan(4).IndexOfAnyExcept(SidChars) < 0;

    private static string Strip(string value) =>
        value.AsSpan().IndexOfAny('%', '\0') < 0 ? value : value.Replace("%", string.Empty, StringComparison.Ordinal).Replace("\0", string.Empty, StringComparison.Ordinal);
}
