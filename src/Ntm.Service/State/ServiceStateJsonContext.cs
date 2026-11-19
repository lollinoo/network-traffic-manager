using System.Text.Json.Serialization;

namespace Ntm.Service.State;

// On-disk shape of state\service-state.json (ARCHITECTURE 5.5, D9): only the accepted policy revision.
internal sealed record ServiceStateDocument(int SchemaVersion, AcceptedRevisionDocument Accepted);

internal sealed record AcceptedRevisionDocument(string PolicyId, long Revision, string ContentSha256, DateTimeOffset AcceptedUtc);

// Strict in both directions: unknown or duplicate members, missing members and nulls for non-nullable members all throw JsonException.
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    AllowDuplicateProperties = false,
    RespectNullableAnnotations = true,
    RespectRequiredConstructorParameters = true,
    WriteIndented = true,
    MaxDepth = 8)]
[JsonSerializable(typeof(ServiceStateDocument))]
internal sealed partial class ServiceStateJsonContext : JsonSerializerContext;
