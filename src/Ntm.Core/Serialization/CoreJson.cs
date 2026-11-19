using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using Ntm.Core.Inventory;
using Ntm.Core.Net;

namespace Ntm.Core.Serialization;

// Canonical text only: whatever IPAddress.ToString() writes is what is accepted back.
public sealed class IPAddressJsonConverter : JsonConverter<IPAddress>
{
    public override IPAddress Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var text = reader.TokenType == JsonTokenType.String ? reader.GetString() : null;
        return IPAddress.TryParse(text, out var address) && address.ToString() == text
            ? address
            : throw new JsonException("Expected a canonical IP address string.");
    }

    public override void Write(Utf8JsonWriter writer, IPAddress value, JsonSerializerOptions options)
        => writer.WriteStringValue(value.ToString());
}

public sealed class CidrJsonConverter : JsonConverter<Cidr>
{
    public override Cidr Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var text = reader.TokenType == JsonTokenType.String ? reader.GetString() : null;
        return Cidr.TryParse(text, out var prefix, out _)
            ? prefix
            : throw new JsonException("Expected a canonical CIDR prefix string.");
    }

    public override void Write(Utf8JsonWriter writer, Cidr value, JsonSerializerOptions options)
        => writer.WriteStringValue(value.ToString());
}

// Exact member names only: no numbers, no "A, B" combinations (they can yield undefined values), no case folding.
internal sealed class StrictEnumConverterFactory : JsonConverterFactory
{
    public override bool CanConvert(Type typeToConvert) => typeToConvert.IsEnum;

    public override JsonConverter CreateConverter(Type typeToConvert, JsonSerializerOptions options)
        => (JsonConverter)Activator.CreateInstance(typeof(StrictEnumConverter<>).MakeGenericType(typeToConvert))!;
}

internal sealed class StrictEnumConverter<T> : JsonConverter<T>
    where T : struct, Enum
{
    private static T Parse(string? name)
        => name is not null && Enum.GetNames<T>().Contains(name)
            ? Enum.Parse<T>(name)
            : throw new JsonException($"Expected a member name of {typeof(T).Name}.");

    public override T Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        => Parse(reader.TokenType == JsonTokenType.String ? reader.GetString() : null);

    public override void Write(Utf8JsonWriter writer, T value, JsonSerializerOptions options)
        => writer.WriteStringValue(value.ToString());

    public override T ReadAsPropertyName(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        => Parse(reader.GetString());

    public override void WriteAsPropertyName(Utf8JsonWriter writer, T value, JsonSerializerOptions options)
        => writer.WritePropertyName(value.ToString());
}

[JsonSerializable(typeof(NetworkSnapshot))]
[JsonSerializable(typeof(SnapshotDiff))]
internal sealed partial class CoreJsonContext : JsonSerializerContext;

// camelCase, string enums, unknown members rejected on read.
public static class CoreJson
{
    private static readonly CoreJsonContext Indented = Create(indented: true);
    private static readonly CoreJsonContext Compact = Create(indented: false);

    public static string SerializeSnapshot(NetworkSnapshot snapshot, bool indented = true)
        => JsonSerializer.Serialize(snapshot, (indented ? Indented : Compact).NetworkSnapshot);

    // JsonException on bad input.
    public static NetworkSnapshot DeserializeSnapshot(ReadOnlySpan<byte> utf8)
    {
        var snapshot = JsonSerializer.Deserialize(utf8, Compact.NetworkSnapshot)
            ?? throw new JsonException("The snapshot must not be null.");
        RejectNullElements(snapshot);
        return snapshot;
    }

    public static string SerializeDiff(SnapshotDiff diff, bool indented = true)
        => JsonSerializer.Serialize(diff, (indented ? Indented : Compact).SnapshotDiff);

    // RespectNullableAnnotations does not cover collection elements; a null left in a list would crash the differ and the fingerprint.
    private static void RejectNullElements(NetworkSnapshot snapshot)
    {
        NoNulls(snapshot.CaptureErrors);
        NoNulls(snapshot.Interfaces);
        NoNulls(snapshot.Routes);
        NoNulls(snapshot.DnsSearchSuffixes);
        NoNulls(snapshot.NrptRules);
        NoNulls(snapshot.VendorServices);
        NoNulls(snapshot.VendorEvents);

        foreach (var networkInterface in snapshot.Interfaces)
        {
            NoNulls(networkInterface.Addresses);
            NoNulls(networkInterface.Gateways);
            NoNulls(networkInterface.DnsServers);
        }

        foreach (var rule in snapshot.NrptRules ?? [])
        {
            NoNulls(rule.Namespaces);
            NoNulls(rule.Servers);
        }
    }

    private static void NoNulls<T>(IReadOnlyList<T>? list)
    {
        if (list is not null && list.Any(element => element is null))
        {
            throw new JsonException("Lists must not contain null elements.");
        }
    }

    private static CoreJsonContext Create(bool indented) => new(new JsonSerializerOptions
    {
        WriteIndented = indented,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        Converters = { new StrictEnumConverterFactory(), new IPAddressJsonConverter(), new CidrJsonConverter() },
    });
}
