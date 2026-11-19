using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Ntm.Contracts;

// On the wire an enum is the exact, case-sensitive name of one defined member (JsonStringEnumMemberName ?? member name).
// JsonStringEnumConverter<T> also takes integers, "A, B" combinations (undefined or substituted values), any casing and padding.
internal sealed class StrictStringEnumConverter<T> : JsonConverter<T>
    where T : struct, Enum
{
    private static readonly (string Name, T Value)[] Members = typeof(T)
        .GetFields(BindingFlags.Public | BindingFlags.Static)
        .Select(f => (f.GetCustomAttribute<JsonStringEnumMemberNameAttribute>()?.Name ?? f.Name, (T)f.GetValue(null)!))
        .ToArray();

    private static readonly Dictionary<string, T> ByName =
        Members.ToDictionary(m => m.Name, m => m.Value, StringComparer.Ordinal);

    private static readonly Dictionary<T, string> ByValue =
        Members.DistinctBy(m => m.Value).ToDictionary(m => m.Value, m => m.Name);

    public override T Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        => reader.TokenType == JsonTokenType.String && ByName.TryGetValue(reader.GetString()!, out var value)
            ? value
            : throw new JsonException($"Expected the name of a defined {typeof(T).Name} member.");

    public override void Write(Utf8JsonWriter writer, T value, JsonSerializerOptions options)
        => writer.WriteStringValue(ByValue.TryGetValue(value, out var name)
            ? name
            : throw new JsonException($"{typeof(T).Name} has no member {value:D}."));
}
