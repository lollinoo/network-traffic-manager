using System.Text.Json.Serialization;

namespace Ntm.Service.Audit;

// One compact JSON object per record: camelCase members, enums as strings, no indentation (JSONL needs a single line).
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true,
    WriteIndented = false)]
[JsonSerializable(typeof(AuditRecord))]
internal sealed partial class AuditJsonContext : JsonSerializerContext;
