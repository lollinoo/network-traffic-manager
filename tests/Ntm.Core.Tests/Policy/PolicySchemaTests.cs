using System.Text.Json;
using System.Text.Json.Nodes;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Policy;

// policies/**/*.json is linked into the output folder "policies" (see Ntm.Core.Tests.csproj).
public class PolicySchemaTests
{
    private static readonly string PoliciesDirectory = Path.Combine(AppContext.BaseDirectory, "policies");

    private static byte[] Example(string fileName) => File.ReadAllBytes(Path.Combine(PoliciesDirectory, "examples", fileName));

    private static byte[] ApprovedRoutes() => Example("approved-routes-inert.json");

    // JsonSchema.Net 8 evaluates a JsonElement, not a JsonNode.
    private static bool IsValid(byte[] json)
    {
        using var document = JsonDocument.Parse(json);
        return PolicySchema.Instance.Evaluate(document.RootElement).IsValid;
    }

    [Theory]
    [InlineData("diagnostics-only.json")]
    [InlineData("approved-routes-inert.json")]
    public void Evaluate_Example_Valid(string fileName)
    {
        Assert.True(IsValid(Example(fileName)));
    }

    [Fact]
    public void Evaluate_Spec91Verbatim_Valid()
    {
        Assert.True(IsValid(PolicyJson.Spec91()));
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("192.0.2.0/33")]
    [InlineData("192.0.2.0")]
    [InlineData("2001:db8::/32")]
    public void Evaluate_RouteExceptionCidrNotIpv4OneToThirtyTwo_Invalid(string cidr)
    {
        Assert.False(IsValid(ApprovedRoutes().With("/network/routeExceptions/0/cidr", cidr)));
    }

    [Fact]
    public void Evaluate_ApprovedRoutesWithNullReference_Invalid()
    {
        Assert.False(IsValid(ApprovedRoutes().With("/authorization/reference", null)));
    }

    [Fact]
    public void Evaluate_ApprovedRoutesWithNullValidUntil_Invalid()
    {
        Assert.False(IsValid(ApprovedRoutes().With("/authorization/validUntilUtc", null)));
    }

    [Fact]
    public void Evaluate_ApprovedRoutesWithoutCapability_Invalid()
    {
        Assert.False(IsValid(ApprovedRoutes().With("/authorization/approvedCapabilities", new JsonArray())));
    }

    [Theory]
    [InlineData("/network/protectedPrefixes")]
    [InlineData("/network/approvedInterfaceIds")]
    public void Evaluate_ApprovedRoutesWithEmptyList_Invalid(string path)
    {
        Assert.False(IsValid(ApprovedRoutes().With(path, new JsonArray())));
    }

    [Fact]
    public void Evaluate_DiagnosticsOnlyWithNullReference_Valid()
    {
        Assert.True(IsValid(Example("diagnostics-only.json").With("/authorization/reference", null)));
    }

    [Theory]
    [InlineData("/unknown")]
    [InlineData("/authorization/unknown")]
    [InlineData("/network/unknown")]
    [InlineData("/network/protectedPrefixes/0/unknown")]
    [InlineData("/network/routeExceptions/0/unknown")]
    [InlineData("/vpn/unknown")]
    [InlineData("/browser/unknown")]
    [InlineData("/health/unknown")]
    [InlineData("/health/targets/0/unknown")]
    [InlineData("/logging/unknown")]
    public void Evaluate_UnknownProperty_Invalid(string path)
    {
        Assert.False(IsValid(ApprovedRoutes().With(path, true)));
    }

    [Theory]
    [InlineData("/schemaVersion")]
    [InlineData("/policyId")]
    [InlineData("/revision")]
    [InlineData("/mode")]
    [InlineData("/killSwitch")]
    [InlineData("/authorization/reference")]
    [InlineData("/network/routeExceptions")]
    [InlineData("/vpn/stopOnConflict")]
    [InlineData("/browser/approvedProxyEndpoint")]
    [InlineData("/health/targets")]
    [InlineData("/logging/maxLocalLogMiB")]
    [InlineData("/network/routeExceptions/0/approvalReference")]
    [InlineData("/health/targets/0/port")]
    public void Evaluate_RequiredFieldMissing_Invalid(string path)
    {
        Assert.False(IsValid(ApprovedRoutes().Without(path)));
    }

    [Theory]
    [InlineData("/network/expectedDnsSuffixes")]
    [InlineData("/network/expectedGatewayPrefixes")]
    [InlineData("/vpn/adapterIds")]
    [InlineData("/vpn/expectedAdapterDescriptions")]
    [InlineData("/vpn/expectedServiceNames")]
    [InlineData("/health/targets/0/path")]
    [InlineData("/health/targets/0/viaProxy")]
    public void Evaluate_OptionalFieldMissing_Valid(string path)
    {
        Assert.True(IsValid(ApprovedRoutes().Without(path)));
    }

    [Theory]
    [InlineData("/policyId", "1pilot")]
    [InlineData("/policyId", "has space")]
    [InlineData("/mode", "Active")]
    [InlineData("/schemaVersion", 2)]
    [InlineData("/revision", 0)]
    [InlineData("/authorization/approvedCapabilities", new[] { "RouteExceptions" })]
    [InlineData("/network/allowedNetworkProfiles", new[] { "Domain" })]
    [InlineData("/network/approvedInterfaceIds", new[] { "not-a-guid" })]
    [InlineData("/network/routeExceptions/0/id", "9route")]
    [InlineData("/network/routeExceptions/0/scope", "PersistentStore")]
    [InlineData("/network/routeExceptions/0/nextHop", "256.0.0.1")]
    [InlineData("/network/routeExceptions/0/validFromUtc", "2000-01-01")]
    [InlineData("/network/protectedPrefixes/0/owner", "Z")]
    [InlineData("/health/targets/0/protocol", "Udp")]
    [InlineData("/health/targets/0/port", 0)]
    [InlineData("/health/targets/0/port", 65536)]
    [InlineData("/health/targets/0/context", "Admin")]
    [InlineData("/health/targets/0/expect", "Maybe")]
    [InlineData("/logging/level", "Trace")]
    public void Evaluate_ValueOutsideSchema_Invalid(string path, object value)
    {
        JsonNode? node = value switch
        {
            string text => text,
            int number => number,
            string[] items => JsonSerializer.SerializeToNode(items),
            _ => throw new ArgumentOutOfRangeException(nameof(value)),
        };

        Assert.False(IsValid(ApprovedRoutes().With(path, node)));
    }
}
