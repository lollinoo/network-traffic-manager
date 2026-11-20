using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using Ntm.Contracts.Dto;

namespace Ntm.Contracts;

// The ONLY serializer entry point. Options are built in code because [JsonSourceGenerationOptions] is ignored
// once custom options are passed to the context. Strict in both directions; every failure is a JsonException.
public static class IpcJson
{
    private static readonly IpcJsonContext Context = new(new JsonSerializerOptions
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        MaxDepth = 16,
    });

    public static byte[] SerializeRequest(IpcRequest request) =>
        JsonSerializer.SerializeToUtf8Bytes(request, Context.IpcRequest);

    public static IpcRequest DeserializeRequest(ReadOnlySpan<byte> utf8)
    {
        RejectBom(utf8);
        return JsonSerializer.Deserialize(utf8, Context.IpcRequest) ?? throw new JsonException();
    }

    public static byte[] SerializeResponse<TData>(IpcResponse<TData> response)
        where TData : class =>
        JsonSerializer.SerializeToUtf8Bytes(response, TypeInfo<TData>());

    public static IpcResponse<TData> DeserializeResponse<TData>(ReadOnlySpan<byte> utf8)
        where TData : class =>
        JsonSerializer.Deserialize(utf8, TypeInfo<TData>()) ?? throw new JsonException();

    // indented UTF-8, no BOM
    public static byte[] SerializeReport(DiagnosticReportDto report)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true }))
        {
            JsonSerializer.Serialize(writer, report, Context.DiagnosticReportDto);
        }

        return stream.ToArray();
    }

    // explicit, so the rule does not depend on how a System.Text.Json overload treats a UTF-8 BOM
    private static void RejectBom(ReadOnlySpan<byte> utf8)
    {
        if (utf8.StartsWith("﻿"u8))
        {
            throw new JsonException();
        }
    }

    private static JsonTypeInfo<IpcResponse<TData>> TypeInfo<TData>()
        where TData : class =>
        Context.GetTypeInfo(typeof(IpcResponse<TData>)) as JsonTypeInfo<IpcResponse<TData>>
        ?? throw new NotSupportedException(typeof(TData).Name);
}

[JsonSerializable(typeof(IpcRequest))]
[JsonSerializable(typeof(IpcResponse<NoData>))]
[JsonSerializable(typeof(IpcResponse<StatusDto>))]
[JsonSerializable(typeof(IpcResponse<SnapshotSummaryDto>))]
[JsonSerializable(typeof(IpcResponse<DiagnosticsRunAcceptedDto>))]
[JsonSerializable(typeof(IpcResponse<EventsPageDto>))]
[JsonSerializable(typeof(IpcResponse<DiagnosticReportDto>))]
[JsonSerializable(typeof(IpcResponse<ReloadPolicyResultDto>))]
[JsonSerializable(typeof(DiagnosticReportDto))]
internal sealed partial class IpcJsonContext : JsonSerializerContext;
