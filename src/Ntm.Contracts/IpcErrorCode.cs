using System.Text.Json.Serialization;

namespace Ntm.Contracts;

[JsonConverter(typeof(StrictStringEnumConverter<IpcErrorCode>))]
public enum IpcErrorCode
{
    // malformed JSON, schema or field validation
    [JsonStringEnumMemberName("BAD_REQUEST")] BadRequest = 1,
    [JsonStringEnumMemberName("UNSUPPORTED_VERSION")] UnsupportedVersion,
    [JsonStringEnumMemberName("UNKNOWN_OPERATION")] UnknownOperation,
    [JsonStringEnumMemberName("REQUEST_TOO_LARGE")] RequestTooLarge,
    [JsonStringEnumMemberName("ACCESS_DENIED")] AccessDenied,
    [JsonStringEnumMemberName("RATE_LIMITED")] RateLimited,
    [JsonStringEnumMemberName("BUSY")] Busy,
    [JsonStringEnumMemberName("TIMEOUT")] Timeout,
    // service starting or stopping, state not ready
    [JsonStringEnumMemberName("UNAVAILABLE")] Unavailable,
    // never carries exception text
    [JsonStringEnumMemberName("INTERNAL_ERROR")] InternalError,
}
