using System.Text.Json.Serialization;

namespace Ntm.Contracts;

// JsonStringEnumConverter<T> accepts integers by default; on the wire an enum is a defined member name or nothing
internal sealed class StrictStringEnumConverter<T>() : JsonStringEnumConverter<T>(null, allowIntegerValues: false)
    where T : struct, Enum;
