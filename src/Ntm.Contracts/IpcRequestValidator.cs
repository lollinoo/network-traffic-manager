using System.Text.RegularExpressions;

namespace Ntm.Contracts;

// shared by the client (fail fast) and the server (authoritative)
public static partial class IpcRequestValidator
{
    // null = valid; checks run in order: version, requestId, operation, parameters
    public static IpcErrorCode? Validate(IpcRequest request)
    {
        if (request.Version != IpcProtocol.Version)
        {
            return IpcErrorCode.UnsupportedVersion;
        }

        if (!IsValidRequestId(request.RequestId))
        {
            return IpcErrorCode.BadRequest;
        }

        if (request.Operation == IpcOperation.Unknown || !Enum.IsDefined(request.Operation))
        {
            return IpcErrorCode.UnknownOperation;
        }

        // each parameter is accepted only on the operation that owns it
        var isDiagnostics = request.Operation == IpcOperation.RunApprovedDiagnostics;
        var isEvents = request.Operation == IpcOperation.GetRecentEvents;

        if (request.ProbeIds is not null && !(isDiagnostics && AreValidProbeIds(request.ProbeIds)))
        {
            return IpcErrorCode.BadRequest;
        }

        if (request.Cursor is not null && !(isEvents && request.Cursor >= 1))
        {
            return IpcErrorCode.BadRequest;
        }

        if (request.PageSize is not null && !(isEvents && request.PageSize is >= 1 and <= IpcProtocol.MaxPageSize))
        {
            return IpcErrorCode.BadRequest;
        }

        return null;
    }

    public static bool IsValidRequestId(string? value) => value is not null && RequestIdPattern().IsMatch(value);

    // ^[A-Za-z][A-Za-z0-9_-]{0,63}\z
    public static bool IsValidProbeId(string? value) => value is not null && ProbeIdPattern().IsMatch(value);

    // 1..16 entries, each a valid id (null fails), no duplicates
    private static bool AreValidProbeIds(IReadOnlyList<string> probeIds)
    {
        if (probeIds.Count is < 1 or > IpcProtocol.MaxProbeIdsPerRequest)
        {
            return false;
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var probeId in probeIds)
        {
            if (!IsValidProbeId(probeId) || !seen.Add(probeId))
            {
                return false;
            }
        }

        return true;
    }

    [GeneratedRegex(@"^[A-Za-z0-9-]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex RequestIdPattern();

    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9_-]{0,63}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ProbeIdPattern();
}
