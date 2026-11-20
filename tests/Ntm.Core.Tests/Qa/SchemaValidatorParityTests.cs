using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Ntm.Core.Policy;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Qa;

// Parity between policies/ntm-policy.schema.json (structural contract shipped to IT) and the C# pipeline (PolicyLoader = strict parser +
// PolicyValidator). The C# side is authoritative and may be stricter than the schema; the opposite (schema rejects, C# accepts) is a defect.
// Mutations are generated from the two shipped examples: remove / unknown member / case-renamed member / wrong type at every node, plus a
// curated list of hostile values (ids with a trailing newline, CIDR /0, IPv6 route prefixes, bad modes, ApprovedRoutes without reference...).
public class SchemaValidatorParityTests
{
    private const string Diagnostics = "diagnostics-only.json";
    private const string Approved = "approved-routes-inert.json";

    private static readonly string PoliciesDirectory = Path.Combine(AppContext.BaseDirectory, "policies");

    public static TheoryData<string> CaseNames => [.. Cases.Keys];

    public static TheoryData<string> InvalidIdLocations
        => ["/policyId", "/network/routeExceptions/0/id", "/health/targets/0/id"];

    private static byte[] Example(string fileName) => File.ReadAllBytes(Path.Combine(PoliciesDirectory, "examples", fileName));

    // Unparseable JSON (or text the evaluator cannot decode, e.g. an unpaired surrogate) counts as a schema rejection.
    private static bool SchemaAccepts(byte[] json)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            return PolicySchema.Instance.Evaluate(document.RootElement).IsValid;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return false;
        }
    }

    private static PolicyValidationResult Load(byte[] json)
        => PolicyLoader.Load(new PolicySourceData(PolicySourceStatus.Ok, json, SignatureStatus.NotPresent), null, PolicyFactory.DefaultNowUtc);

    private static bool CSharpAccepts(byte[] json) => Load(json).IsValid;

    [Theory]
    [InlineData(Diagnostics)]
    [InlineData(Approved)]
    public void Parity_ShippedExample_AcceptedByBoth(string fileName)
    {
        var json = Example(fileName);

        Assert.True(SchemaAccepts(json), "schema");
        Assert.True(CSharpAccepts(json), "C# validator");
    }

    [Fact]
    public void Parity_Spec91_AcceptedByBoth()
    {
        Assert.True(SchemaAccepts(PolicyJson.Spec91()), "schema");
        Assert.True(CSharpAccepts(PolicyJson.Spec91()), "C# validator");
    }

    // The core guarantee: nothing the schema rejects may be trusted by the C# validator.
    [Theory]
    [MemberData(nameof(CaseNames))]
    public void Parity_SchemaRejects_CSharpRejects(string caseName)
    {
        var json = Cases[caseName];

        if (SchemaAccepts(json))
        {
            return;
        }

        var result = Load(json);
        Assert.False(result.IsValid, $"DEFECT: schema rejects but C# accepts: {caseName}");
        Assert.Null(result.Policy);
    }

    // Guard against a vacuous comparison: the generated set must exercise both outcomes of the schema.
    [Fact]
    public void Parity_CaseSet_ExercisesBothSchemaOutcomes()
    {
        var accepted = Cases.Count(c => SchemaAccepts(c.Value));
        var rejected = Cases.Count - accepted;

        Assert.True(Cases.Count >= 1000, $"cases: {Cases.Count}");
        Assert.True(rejected >= 700, $"schema-rejected cases: {rejected}");
        Assert.True(accepted >= 20, $"schema-accepted cases: {accepted}");
    }

    // Informational only: where the schema accepts but C# rejects, C# is (legitimately) stricter. Listed through the diagnostic
    // channel (and to the file named by NTM_PARITY_REPORT); this test never fails on the list itself.
    [Fact]
    public void Parity_SchemaAcceptsButCSharpRejects_IsInformational()
    {
        var stricter = Cases
            .Where(c => SchemaAccepts(c.Value) && !CSharpAccepts(c.Value))
            .Select(c => c.Key)
            .ToList();

        TestContext.Current.SendDiagnosticMessage(
            $"INFORMATIONAL schema-accepts/C#-rejects: {stricter.Count}{Environment.NewLine}{string.Join(Environment.NewLine, stricter)}");
        var report = Environment.GetEnvironmentVariable("NTM_PARITY_REPORT");
        if (!string.IsNullOrEmpty(report))
        {
            File.WriteAllLines(report, stricter);
        }

        Assert.NotNull(stricter);
    }

    // C# authoritative on ids: ^[A-Za-z][A-Za-z0-9_-]{0,63}\z. The schema's "$" lets a trailing "\n" through (informational above);
    // the C# validator must not.
    [Theory]
    [MemberData(nameof(InvalidIdLocations))]
    public void Validate_IdWithTrailingNewlineOrControl_Rejected(string location)
    {
        foreach (var bad in InvalidIds)
        {
            var json = Example(Approved).With(location, JsonValue.Create(bad));

            Assert.False(CSharpAccepts(json), $"{location} <- {Preview(bad)}");
        }
    }

    [Theory]
    [MemberData(nameof(InvalidIdLocations))]
    public void Validate_IdBoundaryValidValues_AcceptedByBoth(string location)
    {
        foreach (var good in new[] { "a", "Z", "a-b_c9", "a" + new string('b', 63) })
        {
            var json = Example(Approved).With(location, JsonValue.Create(good));

            Assert.True(SchemaAccepts(json), $"schema {location} <- {Preview(good)}");
            Assert.True(CSharpAccepts(json), $"C# {location} <- {Preview(good)}");
        }
    }

    private static readonly string[] InvalidIds =
    [
        "", "1a", "-a", "_a", "a b", "a.b", "a:b", "a/b", "a\\b", "a\n", "a\r\n", "\na", " a", "a ", "a\t", "a\0",
        Chr(0xE9) + "a", "a" + Chr(0xE9), "a" + Chr(0x663), Chr(0x663) + "a", "a" + Chr(0x2028),
        new string('b', 65), "a" + new string('b', 64), "ntm-x-pilot\n",
    ];

    private static string Chr(int codePoint) => char.ConvertFromUtf32(codePoint);

    private static string Preview(string value)
    {
        var escaped = JsonSerializer.Serialize(value);
        return escaped.Length <= 48 ? escaped : escaped[..48] + "...";
    }

    private static Dictionary<string, byte[]> BuildCases()
    {
        var raw = new List<(string Name, byte[] Json)>();

        foreach (var file in new[] { Diagnostics, Approved })
        {
            var baseBytes = Example(file);
            var root = JsonNode.Parse(baseBytes)!;
            var nodes = new List<(string Pointer, JsonNode? Node)>();
            Walk(root, "", nodes);

            foreach (var (pointer, node) in nodes)
            {
                if (pointer.Length > 0)
                {
                    raw.Add(($"{file} remove {pointer}", baseBytes.Without(pointer)));
                    foreach (var variant in WrongTypes)
                    {
                        if (JsonValueEquals(node, variant))
                        {
                            continue;
                        }

                        raw.Add(($"{file} retype {pointer} <- {variant}", baseBytes.With(pointer, JsonNode.Parse(variant))));
                    }
                }

                if (node is JsonObject obj)
                {
                    raw.Add(($"{file} unknown-member at '{pointer}'", baseBytes.With($"{pointer}/unknownMember", JsonValue.Create(true))));
                    foreach (var key in obj.Select(p => p.Key).ToList())
                    {
                        raw.Add(($"{file} rename-case {pointer}/{key}", RenameCase(baseBytes, pointer, key)));
                    }
                }
            }
        }

        AddCurated(raw);
        AddRaw(raw);

        var cases = new Dictionary<string, byte[]>(raw.Count);
        for (var i = 0; i < raw.Count; i++)
        {
            cases[string.Create(CultureInfo.InvariantCulture, $"{i:D4} {raw[i].Name}")] = raw[i].Json;
        }

        return cases;
    }

    // Raw JSON literals; every one is a different type from at least some of the nodes it replaces.
    private static readonly string[] WrongTypes = ["\"x\"", "\"\"", "0", "1.5", "-1", "true", "null", "[]", "{}", "[\"x\"]", "{\"a\":1}"];
    // Case name -> UTF-8 policy bytes. Names are stable and unique (index prefix), so a failure points at one mutation.
    private static readonly Dictionary<string, byte[]> Cases = BuildCases();

    private static void Walk(JsonNode? node, string pointer, List<(string, JsonNode?)> output)
    {
        output.Add((pointer, node));
        switch (node)
        {
            case JsonObject obj:
                foreach (var property in obj)
                {
                    Walk(property.Value, $"{pointer}/{property.Key}", output);
                }

                break;
            case JsonArray array:
                for (var i = 0; i < array.Count; i++)
                {
                    Walk(array[i], string.Create(CultureInfo.InvariantCulture, $"{pointer}/{i}"), output);
                }

                break;
        }
    }

    private static bool JsonValueEquals(JsonNode? node, string literal) => JsonNode.DeepEquals(node, JsonNode.Parse(literal));

    // "policyId" -> "PolicyId": a case-insensitive binder would accept it while the schema sees a missing required + unknown member.
    private static byte[] RenameCase(byte[] json, string parentPointer, string key)
    {
        var root = JsonNode.Parse(json)!;
        var parent = parentPointer.Length == 0
            ? root
            : parentPointer.Split('/')[1..].Aggregate(root, (current, token) =>
                (current is JsonArray array ? array[int.Parse(token, CultureInfo.InvariantCulture)] : current[token])!);
        var obj = parent.AsObject();
        var value = obj[key];
        obj.Remove(key);
        obj[char.ToUpperInvariant(key[0]) + key[1..]] = value;
        return Encoding.UTF8.GetBytes(root.ToJsonString());
    }

    private static string S(string value) => JsonSerializer.Serialize(value);

    private static void AddCurated(List<(string Name, byte[] Json)> raw)
    {
        void Add(string file, string pointer, params string[] literals)
        {
            foreach (var literal in literals)
            {
                var preview = literal.Length <= 48 ? literal : literal[..48] + "...";
                raw.Add(($"curated {file} {pointer} <- {preview}", Example(file).With(pointer, JsonNode.Parse(literal))));
            }
        }

        // Mode.
        foreach (var file in new[] { Diagnostics, Approved })
        {
            Add(file, "/mode", S("Active"), S("diagnosticsonly"), S("DIAGNOSTICSONLY"), S(""), S(" DiagnosticsOnly"), S("DiagnosticsOnly\n"),
                S("ApprovedRoutes\n"), S("ApprovedRoutes "), "null", "0", "1", "true", "[]", S("approvedroutes"), S("Both"));
            Add(file, "/killSwitch", S("true"), "0", "1", "null");
            Add(file, "/schemaVersion", "0", "2", "-1", S("1"), "1.5", "1.0", "1e0", "null", "true", "4294967297", "99999999999999999999");
            Add(file, "/revision", "0", "-1", "1.5", "1.0", "1e0", S("1"), "null", "2147483648", "9223372036854775807",
                "9223372036854775808", "99999999999999999999", "9007199254740993");
            Add(file, "/policyId", InvalidIds.Select(S).ToArray());
        }

        // ApprovedRoutes without reference / validity / capability / interface / prefix.
        Add(Diagnostics, "/mode", S("ApprovedRoutes"));
        Add(Approved, "/authorization/reference", "null", S(""), S("x"), "0", "[]", S(" "));
        Add(Approved, "/authorization/validUntilUtc", "null", S(""), S("2000-01-02T00:00:00z"), S("2000-01-02T00:00:00+00:00"),
            S("2000-01-02T00:00:00"), S("2000-01-02T00:00:00Z\n"), S("2000-13-02T00:00:00Z"), S("2000-02-30T00:00:00Z"),
            S("2000-01-02T24:00:00Z"), S("2000-01-02T00:60:00Z"), S("2000-01-02T00:00:60Z"), S("2000-01-02T00:00:00.1234567Z"),
            S("2000-01-02T00:00:00.12345678Z"), S("2000-01-02T00:00:00.Z"), S("0000-01-01T00:00:00Z"), S("9999-12-31T23:59:59.9999999Z"),
            S("2000-01-02t00:00:00Z"), S("2000-1-2T00:00:00Z"), S("+2000-01-02T00:00:00Z"));
        Add(Approved, "/authorization/approvedCapabilities", "[]", "null", "[\"approvedroutes\"]", "[\"ApprovedRoutes\",\"ApprovedRoutes\"]",
            "[\"ApprovedRoutes\",\"Other\"]", "[\"Other\"]", "[\"ApprovedRoutes\",null]", S("ApprovedRoutes"), "[[\"ApprovedRoutes\"]]");
        Add(Approved, "/network/approvedInterfaceIds", "[]", "null");
        Add(Approved, "/network/protectedPrefixes", "[]", "null");
        Add(Diagnostics, "/authorization/reference", S("x"), S(""), "null");
        Add(Diagnostics, "/authorization/validUntilUtc", S("2099-01-01T00:00:00Z"), S("nonsense"));
        Add(Diagnostics, "/authorization/approvedCapabilities", "[\"ApprovedRoutes\"]", "[\"Other\"]");

        // Guid fields (adapter id, VPN adapter ids).
        string[] guids =
        [
            S("{00000000-0000-0000-0000-000000000000}"), S("00000000000000000000000000000000"), S("00000000-0000-0000-0000-000000000000\n"),
            S("0000000-0000-0000-0000-000000000000"), S("00000000-0000-0000-0000-00000000000g"), S(" 00000000-0000-0000-0000-000000000000"),
            S("ABCDEFAB-ABCD-ABCD-ABCD-ABCDEFABCDEF"), S("abcdefab-abcd-abcd-abcd-abcdefabcdef"), S("00000000-0000-0000-0000-000000000000"),
            S("(00000000-0000-0000-0000-000000000000)"), S("urn:uuid:00000000-0000-0000-0000-000000000000"), S(""), "null", "0",
        ];
        Add(Approved, "/network/approvedInterfaceIds/0", guids);
        Add(Approved, "/network/routeExceptions/0/interfaceId", guids);
        Add(Approved, "/vpn/adapterIds", "[\"00000000-0000-0000-0000-000000000000\"]", "[\"{00000000-0000-0000-0000-000000000000}\"]",
            "[\"x\"]", "[]", "[null]", "null");

        // Route exception ids and their other fields.
        Add(Approved, "/network/routeExceptions/0/id", InvalidIds.Select(S).ToArray());
        Add(Approved, "/health/targets/0/id", InvalidIds.Select(S).ToArray());
        Add(Approved, "/network/routeExceptions/0/scope", S("PersistentStore"), S("activestore"), S("ActiveStore\n"), S(""), "null", "0");

        // CIDR: route exceptions are IPv4 /1-/32 only (schema); protected prefixes / gateway prefixes are any family.
        string[] routeCidrs =
        [
            S("0.0.0.0/0"), S("192.0.2.0/0"), S("0.0.0.0/1"), S("128.0.0.0/1"), S("192.0.0.0/7"), S("192.0.2.0/8"), S("192.0.2.0/32"),
            S("192.0.2.1/32"), S("192.0.2.1/24"), S("192.0.2.0/33"), S("192.0.2.0/-1"), S("192.0.2.0/024"), S("192.0.2.0/ 24"),
            S("192.0.2.0"), S("192.0.2/24"), S("192.0.2.0/24\n"), S(" 192.0.2.0/24"), S("2001:db8::/32"), S("::/0"), S("::1/128"),
            S("::ffff:192.0.2.0/120"), S("2001:db8::/129"), S("fe80::/10"), S("10.0.0.0/8"), S("127.0.0.0/8"), S("169.254.0.0/16"),
            S("224.0.0.0/4"), S("255.255.255.255/32"), S("256.0.0.0/8"), S("01.0.0.0/8"), S("192.0.2.0/2e1"), S("192.0.2.0/" + Chr(0xFF11) + Chr(0xFF16)), S(""), "null",
            "0",
        ];
        Add(Approved, "/network/routeExceptions/0/cidr", routeCidrs);
        Add(Approved, "/network/protectedPrefixes/0/cidr", routeCidrs);
        Add(Approved, "/network/protectedPrefixes/1/cidr", routeCidrs);
        Add(Approved, "/network/expectedGatewayPrefixes/0", routeCidrs);
        Add(Approved, "/network/protectedPrefixes/0/owner", S("x"), S("X\n"), S("XY"), S(""), "null");
        Add(Approved, "/network/protectedPrefixes/1/owner", S("x"), S("Y\n"), S("Z"), "null");

        // Next hop.
        Add(Approved, "/network/routeExceptions/0/nextHop", S("1.2.3"), S("01.2.3.4"), S("1.2.3.4\n"), S("1.2.3.4."), S("::1"), S("0.0.0.0"),
            S("255.255.255.255"), S("127.0.0.1"), S("224.0.0.1"), S("169.254.1.1"), S("1.2.3.256"), S("1.2.3.4/24"), S(" 1.2.3.4"),
            S("192.0.2.5"), S("203.0.113.1"), S("::ffff:1.2.3.4"), S("0x7f.0.0.1"), S(Chr(0xFF11) + ".2.3.4"), S(""), "null", "16909060");
        Add(Approved, "/network/routeExceptions/0/validFromUtc", "null", S(""), S("2000-01-01"), S("2000-01-01T00:00:00+01:00"),
            S("2000-01-01T00:00:00Z\n"), S("2000-13-01T00:00:00Z"), S("2000-01-01T00:00:00.12345678Z"), S("2000-01-01T00:00:00,5Z"));
        Add(Approved, "/network/routeExceptions/0/validUntilUtc", "null", S(""), S("2000-01-01T00:00:00Z\n"), S("1999-12-31T00:00:00Z"),
            S("2000-01-01T00:00:00Z"), S("2000-01-01T00:00:00+00:00"));
        Add(Approved, "/network/routeExceptions/0/approvalReference", "null", S(""), "0", "[]");
        Add(Approved, "/network/routeExceptions", "null", "{}", "[null]", "[1]", "[{}]", "[[]]", "[\"x\"]");
        Add(Approved, "/network/allowedNetworkProfiles", "[\"domain\"]", "[\"Domain\"]", "[\"Public\",\"Public\"]", "[\"Public\",\"Private\",\"DomainAuthenticated\"]",
            "[\"DomainAuthenticated\\n\"]", "[null]", "null", "[\"\"]");
        Add(Approved, "/network/requireAuthenticatedDomainNetwork", S("true"), "1", "null");
        Add(Approved, "/network/expectedDnsSuffixes", "[\"\"]", "[\" \"]", "[\"corp.example.invalid\",\"corp.example.invalid\"]", "[null]", "null",
            "[\"corp.example.invalid\\n\"]", "[\"a b\"]");
        Add(Approved, "/network/expectedGatewayPrefixes", "[\"\"]", "[null]", "null", "[\"203.0.113.0/24\",\"203.0.113.0/24\"]");

        // VPN.
        Add(Approved, "/vpn/vendor", S("ivanti"), S("Ivanti\n"), S("Other"), S(""), "null", "0");
        Add(Approved, "/vpn/expectedAdapterDescriptions", "[\"\"]", "[\" \"]", "[null]", "null", "[\"x\"]");
        Add(Approved, "/vpn/expectedServiceNames", "[\"\"]", "[\" \"]", "[null]", "null", "[]");

        // Browser: endpoint pattern ^[A-Za-z0-9.-]+:[0-9]{1,5}$.
        Add(Approved, "/browser/approvedProxyEndpoint", S("proxy.example.invalid:8080"), S("proxy.example.invalid:8080\n"), S("proxy:0"),
            S("proxy:65535"), S("proxy:65536"), S("proxy:99999"), S("proxy:099999"), S("proxy:08080"), S("proxy"), S(":8080"), S("a b:80"),
            S("http://proxy:80"), S("proxy:80/path"), S("user@proxy:80"), S("10.0.0.1:80"), S("[::1]:80"), S("::1:80"), S("proxy:"), S(""),
            S("proxy_x:80"), S(new string('a', 64) + ":80"), S(new string('a', 300) + ":80"), S("-:80"), S(".:80"), S("a..b:80"), "null", "0");
        Add(Approved, "/browser/proxyExpected", S("false"), "0", "null");
        Add(Approved, "/browser/managedByGpo", S("true"), "1", "null");

        // Health.
        foreach (var (ptr, values) in new (string, string[])[]
        {
            ("/health/probeIntervalSeconds", ["9", "10", "3600", "3601", "0", "-1", "60.0", "60.5", "1e2", "\"60\"", "null", "2147483648"]),
            ("/health/probeTimeoutSeconds", ["0", "1", "30", "31", "-1", "5.0", "5.5", "\"5\"", "null", "60"]),
            ("/logging/retentionDays", ["0", "1", "365", "366", "-1", "30.0", "\"30\"", "null"]),
            ("/logging/maxLocalLogMiB", ["0", "1", "1024", "1025", "-1", "50.0", "\"50\"", "null"]),
            ("/logging/level", [S("Debug"), S("Information"), S("Warning"), S("Error"), S("Trace"), S("Critical"), S("information"),
                S("Information\n"), S(""), "null", "0"]),
            ("/health/targets/0/port", ["0", "1", "443", "65535", "65536", "-1", "443.0", "443.5", "\"443\"", "null", "4294967739"]),
            ("/health/targets/0/protocol", [S("Dns"), S("Tcp"), S("Https"), S("Http"), S("Udp"), S("https"), S("Https\n"), S(""), "null"]),
            ("/health/targets/0/owner", [S("X"), S("Y"), S("x"), S("Z"), S("X\n"), S(""), "null"]),
            ("/health/targets/0/context", [S("Service"), S("User"), S("service"), S("Admin"), S("User\n"), S(""), "null"]),
            ("/health/targets/0/expect", [S("Reachable"), S("Unreachable"), S("reachable"), S("Maybe"), S("Reachable\n"), S(""), "null"]),
            ("/health/targets/0/viaProxy", ["true", "false", S("true"), "1", "null"]),
            ("/health/targets/0/path", [S("/"), S("/a b"), S("a"), S(""), S("/\n"), S("/?q=1"), S("http://x/"), S("/%2e%2e/"), "null", "0"]),
            ("/health/targets/0/host", [S("x-service.example.invalid"), S("x-service.example.invalid\n"), S("a b"), S(""), S("a_b"), S("-"),
                S("."), S("a..b"), S("-a"), S("a-"), S("192.0.2.1"), S("999.1.1.1"), S("::1"), S("[::1]"), S("host:443"), S("http://host"),
                S("host/path"), S("h" + Chr(0xF6) + "st"), S("xn--hst-sna"), S(new string('a', 63)), S(new string('a', 64)),
                S(new string('a', 253)), S(new string('a', 254)), S(string.Join('.', Enumerable.Repeat(new string('a', 63), 4))), "null", "0"]),
            ("/health/targets", ["null", "[]", "{}", "[null]", "[1]", "[{}]", "[[]]"]),
        })
        {
            Add(Approved, ptr, values);
        }

        // Duplicate probe / route ids, multiple targets with the same id (schema has no uniqueness rule: informational direction).
        raw.Add(("curated duplicate probe ids", Example(Approved)
            .With("/health/targets", JsonNode.Parse(
                """[{"id":"p","owner":"X","protocol":"Tcp","host":"a.example.invalid","port":1,"context":"Service","expect":"Reachable"},{"id":"p","owner":"X","protocol":"Tcp","host":"b.example.invalid","port":2,"context":"Service","expect":"Reachable"}]"""))));
        raw.Add(("curated duplicate route-exception ids", Example(Approved)
            .With("/network/routeExceptions", JsonNode.Parse(
                """[{"id":"r","cidr":"192.0.2.0/24","scope":"ActiveStore","interfaceId":"00000000-0000-0000-0000-000000000000","nextHop":"203.0.113.1","validFromUtc":"2000-01-01T00:00:00Z","validUntilUtc":"2000-01-02T00:00:00Z","approvalReference":"R"},{"id":"r","cidr":"198.18.0.0/24","scope":"ActiveStore","interfaceId":"00000000-0000-0000-0000-000000000000","nextHop":"203.0.113.1","validFromUtc":"2000-01-01T00:00:00Z","validUntilUtc":"2000-01-02T00:00:00Z","approvalReference":"R"}]"""))));
        raw.Add(("curated overlapping route exceptions", Example(Approved)
            .With("/network/routeExceptions", JsonNode.Parse(
                """[{"id":"r1","cidr":"192.0.2.0/24","scope":"ActiveStore","interfaceId":"00000000-0000-0000-0000-000000000000","nextHop":"203.0.113.1","validFromUtc":"2000-01-01T00:00:00Z","validUntilUtc":"2000-01-02T00:00:00Z","approvalReference":"R"},{"id":"r2","cidr":"192.0.2.0/25","scope":"ActiveStore","interfaceId":"00000000-0000-0000-0000-000000000000","nextHop":"203.0.113.1","validFromUtc":"2000-01-01T00:00:00Z","validUntilUtc":"2000-01-02T00:00:00Z","approvalReference":"R"}]"""))));
        raw.Add(("curated route exception inside protected prefix", Example(Approved)
            .With("/network/routeExceptions/0/cidr", JsonValue.Create("198.51.100.0/25"))));
        raw.Add(("curated route exception covering protected prefix", Example(Approved)
            .With("/network/routeExceptions/0/cidr", JsonValue.Create("198.51.0.0/16"))));
        raw.Add(("curated IPv6 protected prefix only", Example(Approved)
            .With("/network/protectedPrefixes", JsonNode.Parse("""[{"cidr":"2001:db8::/32","owner":"Y"}]"""))));
        raw.Add(("curated IPv6 gateway prefix", Example(Approved)
            .With("/network/expectedGatewayPrefixes", JsonNode.Parse("""["2001:db8::/32"]"""))));
        raw.Add(("curated mixed-case IPv6 prefix", Example(Approved)
            .With("/network/protectedPrefixes/1/cidr", JsonValue.Create("2001:DB8::/32"))));
        raw.Add(("curated non-canonical IPv6 prefix", Example(Approved)
            .With("/network/protectedPrefixes/1/cidr", JsonValue.Create("2001:0db8:0:0:0:0:0:0/32"))));
    }

    private static void AddRaw(List<(string Name, byte[] Json)> raw)
    {
        var approved = Encoding.UTF8.GetString(Example(Approved));

        void Add(string name, string text) => raw.Add(($"raw {name}", Encoding.UTF8.GetBytes(text)));

        Add("empty", "");
        Add("whitespace", "  \n ");
        Add("null", "null");
        Add("empty array", "[]");
        Add("empty object", "{}");
        Add("scalar", "1");
        Add("string", "\"x\"");
        Add("array of policy", $"[{approved}]");
        Add("trailing comma", approved.Replace("\"maxLocalLogMiB\": 50", "\"maxLocalLogMiB\": 50,", StringComparison.Ordinal));
        Add("line comment", "// c\n" + approved);
        Add("block comment", approved.Replace("\"revision\": 1,", "\"revision\": /* c */ 1,", StringComparison.Ordinal));
        Add("trailing content", approved + " {}");
        Add("trailing garbage", approved + "x");
        Add("truncated", approved[..^3]);
        Add("leading garbage", "x" + approved);
        Add("single quotes", approved.Replace('"', '\''));
        Add("NaN revision", approved.Replace("\"revision\": 1,", "\"revision\": NaN,", StringComparison.Ordinal));
        Add("hex revision", approved.Replace("\"revision\": 1,", "\"revision\": 0x1,", StringComparison.Ordinal));
        Add("leading-zero revision", approved.Replace("\"revision\": 1,", "\"revision\": 01,", StringComparison.Ordinal));
        Add("duplicate revision", approved.Replace("\"revision\": 1,", "\"revision\": 1, \"revision\": 2,", StringComparison.Ordinal));
        Add("duplicate revision downgrade", approved.Replace("\"revision\": 1,", "\"revision\": 2, \"revision\": 0,", StringComparison.Ordinal));
        Add("duplicate mode", approved.Replace("\"mode\": \"ApprovedRoutes\",",
            "\"mode\": \"DiagnosticsOnly\", \"mode\": \"ApprovedRoutes\",", StringComparison.Ordinal));
        Add("duplicate nested member", approved.Replace("\"proxyExpected\": false,", "\"proxyExpected\": false, \"proxyExpected\": true,",
            StringComparison.Ordinal));
        Add("escaped member name", approved.Replace("\"revision\"", "\"re\\u0076ision\"", StringComparison.Ordinal));
        Add("escaped value (valid escape)", approved.Replace("\"ApprovedRoutes\"", "\"Approved\\u0052outes\"", StringComparison.Ordinal));
        Add("unpaired surrogate in id", approved.Replace("ntm-x-example", "ntm-\\ud800", StringComparison.Ordinal));
        Add("control char U+0001 in id", approved.Replace("ntm-x-example", "ntm-\u0001", StringComparison.Ordinal));
        Add("control char in value", approved.Replace("EXAMPLE-NOT-APPROVED", "EXAMPLE\nNOT", StringComparison.Ordinal));
        Add("tab-indented", approved.Replace("  ", "\t", StringComparison.Ordinal));
        Add("depth 100", new string('[', 100) + new string(']', 100));
        Add("deeply nested unknown", approved.Replace("\"revision\": 1,",
            "\"revision\": 1, \"x\": " + new string('[', 80) + new string(']', 80) + ",", StringComparison.Ordinal));

        // Byte-level cases that cannot be written as a .NET string.
        raw.Add(("raw UTF-8 BOM prefix", [.. Encoding.UTF8.GetPreamble(), .. Example(Approved)]));
        raw.Add(("raw UTF-16 LE", Encoding.Unicode.GetBytes(approved)));
        raw.Add(("raw invalid UTF-8 byte in string", [.. Example(Approved).Take(300), 0xFF, .. Example(Approved).Skip(300)]));
        raw.Add(("raw NUL byte", [.. Example(Approved).Take(10), 0x00, .. Example(Approved).Skip(10)]));
        raw.Add(("raw padded beyond 256 KiB", [.. Example(Approved), .. Enumerable.Repeat((byte)' ', PolicyParser.MaxBytes + 1)]));
        raw.Add(("raw exactly 256 KiB", [.. Example(Approved), .. Enumerable.Repeat((byte)' ', PolicyParser.MaxBytes - Example(Approved).Length)]));
    }
}
