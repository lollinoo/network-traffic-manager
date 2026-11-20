using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Ntm.Contracts.Dto;

namespace Ntm.Contracts.Tests;

public class ContractShapeTests
{
    private static readonly Assembly Contracts = typeof(IpcRequest).Assembly;

    // a property named like one of these would let the client smuggle a target, a secret or a command
    private static readonly string[] ForbiddenNameFragments =
        ["host", "url", "path", "file", "script", "command", "user", "password", "token", "cookie"];

    private static readonly Type[] ResponseDataTypes =
    [
        typeof(NoData),
        typeof(StatusDto),
        typeof(SnapshotSummaryDto),
        typeof(DiagnosticsRunAcceptedDto),
        typeof(EventsPageDto),
        typeof(DiagnosticReportDto),
        typeof(ReloadPolicyResultDto),
    ];

    // every wire record (envelope + DTOs); records are recognised by their synthesized Clone method
    private static IEnumerable<Type> WireRecords =>
        Contracts.GetExportedTypes().Where(t => t.IsClass && t.GetMethod("<Clone>$") is not null);

    private static IEnumerable<Type> WireEnums =>
        WireRecords.SelectMany(MemberTypes).Where(t => t.IsEnum).Distinct();

    private static IEnumerable<Type> MemberTypes(Type type) =>
        type.GetProperties().Select(p => p.PropertyType)
            .Concat(type.GetFields().Select(f => f.FieldType))
            .SelectMany(Flatten);

    // unwraps Nullable<T>, IReadOnlyList<T>, arrays and any other generic argument
    private static IEnumerable<Type> Flatten(Type type)
    {
        Type[] inner = type.IsArray ? [type.GetElementType()!] : type.GetGenericArguments();
        return new[] { type }.Concat(inner.SelectMany(Flatten));
    }

    // JsonSerializableAttribute does not expose its type argument: read it from the attribute metadata
    private static IEnumerable<Type> RegisteredTypes() =>
        typeof(IpcJsonContext).GetCustomAttributesData()
            .Where(d => d.AttributeType == typeof(JsonSerializableAttribute))
            .Select(d => (Type)d.ConstructorArguments[0].Value!);

    private static bool IsUntyped(Type type) =>
        type == typeof(object) || type == typeof(JsonElement) || type == typeof(JsonDocument)
        || typeof(JsonNode).IsAssignableFrom(type);

    [Fact]
    public void IpcRequest_PropertySet_IsPinned()
    {
        var names = typeof(IpcRequest).GetProperties().Select(p => p.Name).Order(StringComparer.Ordinal);

        Assert.Equal(["Cursor", "Operation", "PageSize", "ProbeIds", "RequestId", "Version"], names);
    }

    [Fact]
    public void WireRecords_AreDiscovered()
    {
        var names = WireRecords.Select(t => t.Name).ToList();

        Assert.Contains("IpcRequest", names);
        Assert.Contains("IpcResponse`1", names);
        Assert.Contains(nameof(StatusDto), names);
        Assert.Contains(nameof(EventDto), names);
    }

    [Fact]
    public void WireRecords_PropertyNames_AvoidTargetAndSecretWords()
    {
        var offenders = WireRecords
            .SelectMany(t => t.GetProperties().Select(p => $"{t.Name}.{p.Name}"))
            .Where(n => ForbiddenNameFragments.Any(f => n.Contains(f, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        Assert.Empty(offenders);
    }

    [Fact]
    public void WireRecords_Members_HaveNoUntypedValues()
    {
        var offenders = WireRecords
            .SelectMany(t => MemberTypes(t).Where(IsUntyped).Select(m => $"{t.Name}: {m.Name}"))
            .ToList();

        Assert.Empty(offenders);
    }

    [Fact]
    public void ContractsAssembly_HasNoPolymorphismAttributes()
    {
        var offenders = Contracts.GetExportedTypes()
            .SelectMany(t => new MemberInfo[] { t }.Concat(t.GetProperties()))
            .Where(m => m.IsDefined(typeof(JsonDerivedTypeAttribute), inherit: false)
                || m.IsDefined(typeof(JsonPolymorphicAttribute), inherit: false))
            .Select(m => m.Name)
            .ToList();

        Assert.Empty(offenders);
    }

    [Fact]
    public void IpcJsonContext_RegisteredResponseTypes_MatchEveryResponseDataType()
    {
        var registered = RegisteredTypes()
            .Where(t => t.IsGenericType && t.GetGenericTypeDefinition() == typeof(IpcResponse<>))
            .Select(t => t.GetGenericArguments()[0]);

        Assert.Equal(ResponseDataTypes.OrderBy(t => t.Name, StringComparer.Ordinal), registered.OrderBy(t => t.Name, StringComparer.Ordinal));
    }

    [Fact]
    public void IpcJsonContext_RegistersTheRequestAndTheReport()
    {
        var registered = RegisteredTypes().ToList();

        Assert.Contains(typeof(IpcRequest), registered);
        Assert.Contains(typeof(DiagnosticReportDto), registered);
    }

    [Fact]
    public void WireEnums_AreDiscovered()
    {
        var names = WireEnums.Select(t => t.Name).ToList();

        Assert.Contains(nameof(IpcOperation), names);
        Assert.Contains(nameof(IpcErrorCode), names);
        Assert.Contains(nameof(ServiceState), names);
        Assert.Contains(nameof(NtmStatusCode), names);
        Assert.Contains(nameof(ProbeContext), names);
        Assert.Contains(nameof(DiffAttribution), names);
    }

    // a wire enum is a defined member name or nothing: no integer, no numeric string, no undefined value, in both directions
    [Fact]
    public void WireEnums_RejectIntegersAndUndefinedValues()
    {
        var offenders = new List<string>();
        foreach (var type in WireEnums)
        {
            foreach (var json in new[] { "0", "1", "42" })
            {
                CheckThrows(() => JsonSerializer.Deserialize(json, type), $"{type.Name} reads {json}");
            }

            // IpcOperation deliberately maps unknown strings to Unknown (UNKNOWN_OPERATION)
            if (type != typeof(IpcOperation))
            {
                foreach (var json in new[] { "true", "\"0\"", "\"1\"", "\"Bogus\"", "\"\"", "\" \"" })
                {
                    CheckThrows(() => JsonSerializer.Deserialize(json, type), $"{type.Name} reads {json}");
                }
            }

            CheckThrows(() => JsonSerializer.Serialize(Enum.ToObject(type, 99), type), $"{type.Name} writes 99");
        }

        Assert.Empty(offenders);

        void CheckThrows(Action action, string what)
        {
            try
            {
                action();
                offenders.Add(what);
            }
            catch (JsonException)
            {
                // rejected, as required
            }
        }
    }

    // only the exact, case-sensitive wire name of one member is accepted: no "A, B" (it can yield an undefined or a substituted value), no case folding, no padding, no C# name where the wire name differs
    [Fact]
    public void WireEnums_RejectCombinedCaseFoldedAndPaddedNames()
    {
        var offenders = new List<string>();
        foreach (var type in WireEnums.Where(t => t != typeof(IpcOperation)))
        {
            var wireNames = Enum.GetValues(type).Cast<object>()
                .Select(v => (Value: v, Wire: JsonSerializer.Serialize(v, type).Trim('"')))
                .ToList();

            foreach (var (value, wire) in wireNames)
            {
                var variants = new List<string> { wire.ToLowerInvariant(), wire.ToUpperInvariant(), $" {wire}", $"{wire} ", value.ToString()! };
                foreach (var other in wireNames.Where(o => !Equals(o.Value, value)).Take(2))
                {
                    variants.Add($"{wire}, {other.Wire}");
                    variants.Add($"{wire},{other.Wire}");
                }

                foreach (var variant in variants.Where(v => v != wire))
                {
                    try
                    {
                        var read = JsonSerializer.Deserialize($"\"{variant}\"", type);
                        offenders.Add($"{type.Name} reads \"{variant}\" as {read}");
                    }
                    catch (JsonException)
                    {
                        // rejected, as required
                    }
                }
            }
        }

        Assert.Empty(offenders);
    }

    [Fact]
    public void WireEnums_EveryDefinedMemberRoundTripsAsItsName()
    {
        var offenders = new List<string>();
        foreach (var type in WireEnums.Where(t => t != typeof(IpcOperation)))
        {
            foreach (var value in Enum.GetValues(type))
            {
                var json = JsonSerializer.Serialize(value, type);
                if (!json.StartsWith('"') || !Equals(value, JsonSerializer.Deserialize(json, type)))
                {
                    offenders.Add($"{type.Name}.{value}");
                }
            }
        }

        Assert.Empty(offenders);
    }
}
