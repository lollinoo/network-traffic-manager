using Json.Schema;

namespace Ntm.Core.Tests.TestKit;

// JsonSchema.Net registers every schema by $id in a process-wide registry and refuses to register the same $id twice, so all test
// classes must share this one lazily built instance instead of loading the file themselves.
internal static class PolicySchema
{
    private static readonly Lazy<JsonSchema> Shared = new(
        () => JsonSchema.FromFile(Path.Combine(AppContext.BaseDirectory, "policies", "ntm-policy.schema.json")));

    public static JsonSchema Instance => Shared.Value;
}
