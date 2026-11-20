using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Ntm.Core.Inventory;
using Ntm.Core.Serialization;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Serialization;

public class CoreJsonTests
{
    private static NetworkSnapshot Sample() => new SnapshotBuilder()
        .Interface("Ethernet").Address("203.0.113.10/24").Address("2001:db8::10/64").Gateway("203.0.113.1")
            .Dns("203.0.113.2").DnsSuffix("corp.example").Category(NetworkCategory.DomainAuthenticated).Ipv6(30)
            .Route("0.0.0.0/0", "203.0.113.1", metric: 10)
            .Route("2001:db8::/32")
        .Interface("Tunnel").IfType(131, 5).Address("198.51.100.5/24")
            .Route("198.51.100.0/24")
        .DnsSearchSuffixes("corp.example")
        .Nrpt(["corp.example"], ["203.0.113.2"])
        .VendorService("PulseSecureService", VendorServiceState.Running)
        .VendorEvent(100, new DateTimeOffset(2026, 1, 15, 7, 59, 0, TimeSpan.Zero))
        .Build();

    private static JsonNode SampleJson() => JsonNode.Parse(CoreJson.SerializeSnapshot(Sample()))!;

    private static byte[] Utf8(JsonNode node) => Encoding.UTF8.GetBytes(node.ToJsonString());

    private static SnapshotDiff SampleDiff() => new(
        [new DiffEntry(DiffArea.Route, ChangeKind.Added, "route:10.0.0.0/8:0.0.0.0:x", DiffTag.Unattributed,
            [new FieldChange("metric", "10", null)])],
        new Dictionary<DiffArea, int> { [DiffArea.Route] = 1 },
        [DiffFinding.IdentityAmbiguous]);

    [Fact]
    public void DeserializeSnapshot_SerializedSnapshot_RoundTripsWithEqualFingerprint()
    {
        var original = Sample();

        var restored = CoreJson.DeserializeSnapshot(Encoding.UTF8.GetBytes(CoreJson.SerializeSnapshot(original)));

        Assert.Equal(SnapshotFingerprint.Compute(original), SnapshotFingerprint.Compute(restored));
        Assert.Equal(original.CapturedUtc, restored.CapturedUtc);
        Assert.Equal(IPAddress.Parse("2001:db8::10"), restored.Interfaces[0].Addresses[1].Address);
    }

    [Fact]
    public void DeserializeSnapshot_CompactSnapshot_RoundTripsWithEqualFingerprint()
    {
        var original = Sample();

        var restored = CoreJson.DeserializeSnapshot(Encoding.UTF8.GetBytes(CoreJson.SerializeSnapshot(original, indented: false)));

        Assert.Equal(SnapshotFingerprint.Compute(original), SnapshotFingerprint.Compute(restored));
    }

    [Fact]
    public void SerializeSnapshot_NotIndented_IsSingleLine()
    {
        var json = CoreJson.SerializeSnapshot(Sample(), indented: false);

        Assert.DoesNotContain('\n', json);
    }

    [Fact]
    public void SerializeSnapshot_Indented_IsMultiLine()
    {
        var json = CoreJson.SerializeSnapshot(Sample());

        Assert.Contains('\n', json);
    }

    [Fact]
    public void SerializeSnapshot_CidrAndIpAddress_WrittenAsCanonicalStrings()
    {
        var root = SampleJson();

        Assert.Equal("0.0.0.0/0", (string?)root["routes"]![0]!["destination"]);
        Assert.Equal("203.0.113.1", (string?)root["routes"]![0]!["nextHop"]);
        Assert.Equal("2001:db8::/32", (string?)root["routes"]![1]!["destination"]);
        Assert.Equal("::", (string?)root["routes"]![1]!["nextHop"]);
        Assert.Equal("2001:db8::10", (string?)root["interfaces"]![0]!["addresses"]![1]!["address"]);
        Assert.Equal("203.0.113.2", (string?)root["nrptRules"]![0]!["servers"]![0]);
    }

    [Fact]
    public void SerializeSnapshot_Enums_WrittenAsStrings()
    {
        var root = SampleJson();

        Assert.Equal("Service", (string?)root["context"]);
        Assert.Equal("Up", (string?)root["interfaces"]![0]!["operStatus"]);
        Assert.Equal("DomainAuthenticated", (string?)root["interfaces"]![0]!["category"]);
        Assert.Equal("GroupPolicy", (string?)root["nrptRules"]![0]!["source"]);
        Assert.Equal("Running", (string?)root["vendorServices"]![0]!["state"]);
    }

    [Fact]
    public void SerializeSnapshot_PropertyNames_AreCamelCase()
    {
        var root = SampleJson().AsObject();

        Assert.Contains("schemaVersion", root.Select(p => p.Key));
        Assert.Contains("capturedUtc", root.Select(p => p.Key));
        Assert.DoesNotContain("SchemaVersion", root.Select(p => p.Key));
    }

    [Fact]
    public void DeserializeSnapshot_UnknownField_ThrowsJsonException()
    {
        var root = SampleJson();
        root["unexpected"] = 1;

        Assert.Throws<JsonException>(() => CoreJson.DeserializeSnapshot(Utf8(root)));
    }

    [Fact]
    public void DeserializeSnapshot_UnknownNestedField_ThrowsJsonException()
    {
        var root = SampleJson();
        root["routes"]![0]!["unexpected"] = 1;

        Assert.Throws<JsonException>(() => CoreJson.DeserializeSnapshot(Utf8(root)));
    }

    [Fact]
    public void DeserializeSnapshot_DuplicateProperty_ThrowsJsonException()
    {
        var json = CoreJson.SerializeSnapshot(Sample(), indented: false)
            .Replace("\"complete\":true", "\"complete\":true,\"complete\":false", StringComparison.Ordinal);

        Assert.Throws<JsonException>(() => CoreJson.DeserializeSnapshot(Encoding.UTF8.GetBytes(json)));
    }

    [Theory]
    [InlineData("not-an-ip")]
    [InlineData("10.1")]
    [InlineData("")]
    public void DeserializeSnapshot_InvalidIpAddressText_ThrowsJsonException(string text)
    {
        var root = SampleJson();
        root["routes"]![0]!["nextHop"] = text;

        Assert.Throws<JsonException>(() => CoreJson.DeserializeSnapshot(Utf8(root)));
    }

    [Theory]
    [InlineData("10.0.0.1/8")]
    [InlineData("10.0.0.0")]
    [InlineData("10.0.0.0/33")]
    [InlineData("")]
    public void DeserializeSnapshot_InvalidCidrText_ThrowsJsonException(string text)
    {
        var root = SampleJson();
        root["routes"]![0]!["destination"] = text;

        Assert.Throws<JsonException>(() => CoreJson.DeserializeSnapshot(Utf8(root)));
    }

    [Fact]
    public void DeserializeSnapshot_NonStringAddress_ThrowsJsonException()
    {
        var root = SampleJson();
        root["routes"]![0]!["nextHop"] = 5;

        Assert.Throws<JsonException>(() => CoreJson.DeserializeSnapshot(Utf8(root)));
    }

    [Fact]
    public void DeserializeSnapshot_MissingRequiredMember_ThrowsJsonException()
    {
        var root = SampleJson();
        root.AsObject().Remove("interfaces");

        Assert.Throws<JsonException>(() => CoreJson.DeserializeSnapshot(Utf8(root)));
    }

    [Fact]
    public void DeserializeSnapshot_NullForNonNullableMember_ThrowsJsonException()
    {
        var root = SampleJson();
        root["routes"] = null;

        Assert.Throws<JsonException>(() => CoreJson.DeserializeSnapshot(Utf8(root)));
    }

    [Fact]
    public void DeserializeSnapshot_NullForNullableMember_Succeeds()
    {
        var root = SampleJson();
        root["nrptRules"] = null;

        var snapshot = CoreJson.DeserializeSnapshot(Utf8(root));

        Assert.Null(snapshot.NrptRules);
    }

    [Fact]
    public void SerializeSnapshot_OrdinaryInterface_OmitsFilterInterface()
    {
        // Written only when true: snapshots without filters keep the same JSON (and fingerprint) as before the field existed.
        var root = SampleJson();

        Assert.False(root["interfaces"]![0]!.AsObject().ContainsKey("filterInterface"));
    }

    [Fact]
    public void DeserializeSnapshot_FilterInterface_RoundTrips()
    {
        var original = new SnapshotBuilder().Interface("Ethernet").Interface("Ethernet-QoS Packet Scheduler-0000").Filter().Build();

        var json = CoreJson.SerializeSnapshot(original);
        var restored = CoreJson.DeserializeSnapshot(Encoding.UTF8.GetBytes(json));

        Assert.True((bool)JsonNode.Parse(json)!["interfaces"]![1]!["filterInterface"]!);
        Assert.Equal([false, true], restored.Interfaces.Select(i => i.FilterInterface));
    }

    [Fact]
    public void DeserializeSnapshot_FilterInterfaceMissing_ReadsAsFalse()
    {
        // A snapshot file saved before the field existed.
        var root = SampleJson();
        Assert.False(root["interfaces"]![0]!.AsObject().ContainsKey("filterInterface"));

        var snapshot = CoreJson.DeserializeSnapshot(Utf8(root));

        Assert.All(snapshot.Interfaces, i => Assert.False(i.FilterInterface));
    }

    [Fact]
    public void DeserializeSnapshot_NotJson_ThrowsJsonException()
    {
        Assert.Throws<JsonException>(() => CoreJson.DeserializeSnapshot("not json"u8));
    }

    [Fact]
    public void SerializeDiff_Diff_WritesCamelCaseNamesAndStringEnums()
    {
        var root = JsonNode.Parse(CoreJson.SerializeDiff(SampleDiff()))!;

        Assert.Equal("Route", (string?)root["changes"]![0]!["area"]);
        Assert.Equal("Added", (string?)root["changes"]![0]!["kind"]);
        Assert.Equal("Unattributed", (string?)root["changes"]![0]!["tag"]);
        Assert.Equal("metric", (string?)root["changes"]![0]!["fields"]![0]!["field"]);
        Assert.Null(root["changes"]![0]!["fields"]![0]!["after"]);
        Assert.Equal(1, (int?)root["countsByArea"]!["Route"]);
        Assert.Equal("IdentityAmbiguous", (string?)root["findings"]![0]);
    }

    [Fact]
    public void SerializeDiff_NotIndented_IsSingleLine()
    {
        var json = CoreJson.SerializeDiff(SampleDiff(), indented: false);

        Assert.DoesNotContain('\n', json);
    }
}
