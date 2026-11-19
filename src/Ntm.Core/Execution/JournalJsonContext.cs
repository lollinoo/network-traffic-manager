using System.Text.Json;
using System.Text.Json.Serialization;
using Ntm.Core.Serialization;

namespace Ntm.Core.Execution;

// One compact line per record: camelCase, enum member names only, canonical IP/CIDR text, no unknown or duplicate
// members, every constructor parameter present (a nullable one may be an explicit null).
[JsonSerializable(typeof(JournalRecord))]
internal sealed partial class JournalJsonContext : JsonSerializerContext
{
    public static JournalJsonContext Strict { get; } = new(new JsonSerializerOptions
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        Converters = { new StrictEnumConverterFactory(), new IPAddressJsonConverter(), new CidrJsonConverter() },
    });
}
