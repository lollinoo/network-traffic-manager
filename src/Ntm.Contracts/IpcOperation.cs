using System.Text.Json;
using System.Text.Json.Serialization;

namespace Ntm.Contracts;

[JsonConverter(typeof(IpcOperationJsonConverter))]
public enum IpcOperation
{
    // never written; produced for any unrecognised string -> UNKNOWN_OPERATION
    Unknown = 0,
    GetStatus,
    GetSnapshotSummary,
    RunApprovedDiagnostics,
    GetRecentEvents,
    ExportDiagnosticReport,
    ReloadPolicy,
}

public sealed class IpcOperationJsonConverter : JsonConverter<IpcOperation>
{
    public override IpcOperation Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        // integers rejected
        if (reader.TokenType != JsonTokenType.String)
        {
            throw new JsonException();
        }

        // exact, case-sensitive
        return reader.GetString() switch
        {
            nameof(IpcOperation.GetStatus) => IpcOperation.GetStatus,
            nameof(IpcOperation.GetSnapshotSummary) => IpcOperation.GetSnapshotSummary,
            nameof(IpcOperation.RunApprovedDiagnostics) => IpcOperation.RunApprovedDiagnostics,
            nameof(IpcOperation.GetRecentEvents) => IpcOperation.GetRecentEvents,
            nameof(IpcOperation.ExportDiagnosticReport) => IpcOperation.ExportDiagnosticReport,
            nameof(IpcOperation.ReloadPolicy) => IpcOperation.ReloadPolicy,
            _ => IpcOperation.Unknown,
        };
    }

    public override void Write(Utf8JsonWriter writer, IpcOperation value, JsonSerializerOptions options)
    {
        if (value == IpcOperation.Unknown || !Enum.IsDefined(value))
        {
            throw new JsonException();
        }

        writer.WriteStringValue(value.ToString());
    }
}
