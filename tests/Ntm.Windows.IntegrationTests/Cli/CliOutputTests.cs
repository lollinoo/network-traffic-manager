using System.Net;
using System.Text;
using System.Text.Json;
using Ntm.Cli;
using Ntm.Core.Browser;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Policy;
using Ntm.Core.Probes;
using Ntm.Core.Routing;
using Ntm.Core.Serialization;

namespace Ntm.Windows.IntegrationTests.Cli;

public class CliOutputTests
{
    private static readonly DateTimeOffset Captured = new(2026, 11, 19, 10, 0, 0, TimeSpan.Zero);

    private static NetworkSnapshot Snapshot(params RouteEntry[] routes) => new(
        NetworkSnapshot.CurrentSchemaVersion, Captured, ExecutionContextKind.User, true, [],
        [new NetworkInterfaceInfo(
            Guid.Parse("11111111-1111-1111-1111-111111111111"), 1, 5, "Ethernet", "Test adapter", 6, 0, OperStatus.Up,
            new IpFamilyState(true, 25, false), null,
            [new InterfaceAddress(IPAddress.Parse("10.0.0.5"), 24)], [IPAddress.Parse("10.0.0.1")], [IPAddress.Parse("10.0.0.2")],
            "corp.example", NetworkCategory.DomainAuthenticated)],
        routes, ["corp.example"], [], null, null);

    private static RouteEntry Route(string cidr) => new(
        Cidr.Parse(cidr), IPAddress.Parse("10.0.0.1"), 1, 10, 3, 0, 0, false, false, true);

    private static string Run(Action<StringWriter> write)
    {
        using var writer = new StringWriter();
        write(writer);
        return writer.ToString();
    }

    [Fact]
    public void WriteError_WritesEnvelopeAndReturnsExitCode()
    {
        using var stderr = new StringWriter();

        var exit = CliOutput.WriteError(stderr, "BAD_ARGUMENT", "Unknown option --x.", ExitCodes.Usage);

        Assert.Equal(ExitCodes.Usage, exit);
        using var doc = JsonDocument.Parse(stderr.ToString());
        var root = doc.RootElement;
        Assert.Equal(JsonValueKind.False, root.GetProperty("ok").ValueKind);
        Assert.Equal("BAD_ARGUMENT", root.GetProperty("code").GetString());
        Assert.Equal("Unknown option --x.", root.GetProperty("message").GetString());
        Assert.Equal(3, root.EnumerateObject().Count());
    }

    [Fact]
    public void WriteError_ReturnsPassedExitCodeWhateverItIs()
    {
        using var stderr = new StringWriter();

        Assert.Equal(ExitCodes.Internal, CliOutput.WriteError(stderr, "INTERNAL", "boom", ExitCodes.Internal));
        Assert.Equal(ExitCodes.InputError, CliOutput.WriteError(stderr, "IO", "missing", ExitCodes.InputError));
    }

    [Fact]
    public void WriteJson_ProbeReport_WritesEnumsAsStringsInCamelCase()
    {
        var report = new ProbeReport(
            ExecutionContextKind.User,
            [
                new ProbeLine("web", ProbeProtocol.Https, ExecutionContextKind.User, ProbeOutcome.ProbeOk, "PROBE_OK", true, 42, 200),
                new ProbeLine("svc", ProbeProtocol.Tcp, ExecutionContextKind.Service, null, "SKIPPED_CONTEXT", false, 0, null),
            ],
            null);

        var json = Run(w => CliOutput.WriteJson(w, report, CliJsonContext.Default.ProbeReport));

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        Assert.Equal("User", root.GetProperty("context").GetString());
        Assert.Equal(JsonValueKind.Null, root.GetProperty("code").ValueKind);
        var first = root.GetProperty("results")[0];
        Assert.Equal("web", first.GetProperty("id").GetString());
        Assert.Equal("Https", first.GetProperty("protocol").GetString());
        Assert.Equal("User", first.GetProperty("context").GetString());
        Assert.Equal("ProbeOk", first.GetProperty("outcome").GetString());
        Assert.Equal("PROBE_OK", first.GetProperty("code").GetString());
        Assert.True(first.GetProperty("meetsExpectation").GetBoolean());
        Assert.Equal(42, first.GetProperty("elapsedMs").GetInt64());
        Assert.Equal(200, first.GetProperty("httpStatus").GetInt32());
        var skipped = root.GetProperty("results")[1];
        Assert.Equal("Service", skipped.GetProperty("context").GetString());
        Assert.Equal(JsonValueKind.Null, skipped.GetProperty("outcome").ValueKind);
        Assert.Equal("SKIPPED_CONTEXT", skipped.GetProperty("code").GetString());
    }

    [Fact]
    public void WriteJson_ProbeReport_WithTopLevelCode_WritesIt()
    {
        var report = new ProbeReport(ExecutionContextKind.User, [], "NO_PROBES");

        var json = Run(w => CliOutput.WriteJson(w, report, CliJsonContext.Default.ProbeReport));

        using var doc = JsonDocument.Parse(json);
        Assert.Equal("NO_PROBES", doc.RootElement.GetProperty("code").GetString());
        Assert.Equal(0, doc.RootElement.GetProperty("results").GetArrayLength());
    }

    [Fact]
    public void WriteJson_RouteReport_WritesAddressesAndPrefixAsText()
    {
        var report = new RouteReport(
            IPAddress.Parse("10.1.2.3"), true, "Ethernet", Guid.Parse("11111111-1111-1111-1111-111111111111"),
            IPAddress.Parse("10.0.0.1"), Cidr.Parse("10.1.0.0/16"), 35, 1, IPAddress.Parse("10.0.0.1"), true,
            RouteSelectionOutcome.Selected);

        var json = Run(w => CliOutput.WriteJson(w, report, CliJsonContext.Default.RouteReport));

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        Assert.Equal("10.1.2.3", root.GetProperty("destination").GetString());
        Assert.True(root.GetProperty("found").GetBoolean());
        Assert.Equal("Ethernet", root.GetProperty("interfaceName").GetString());
        Assert.Equal("11111111-1111-1111-1111-111111111111", root.GetProperty("interfaceId").GetString());
        Assert.Equal("10.0.0.1", root.GetProperty("nextHop").GetString());
        Assert.Equal("10.1.0.0/16", root.GetProperty("prefix").GetString());
        Assert.Equal(35, root.GetProperty("effectiveMetric").GetInt64());
        Assert.Equal(1UL, root.GetProperty("nativeInterfaceLuid").GetUInt64());
        Assert.Equal("10.0.0.1", root.GetProperty("nativeNextHop").GetString());
        Assert.True(root.GetProperty("agreement").GetBoolean());
        Assert.Equal("Selected", root.GetProperty("selection").GetString());
    }

    [Fact]
    public void WriteJson_RouteReport_NotFound_WritesNulls()
    {
        var report = new RouteReport(
            IPAddress.Parse("203.0.113.9"), false, null, null, null, null, null, null, null, false, RouteSelectionOutcome.NoRoute);

        var json = Run(w => CliOutput.WriteJson(w, report, CliJsonContext.Default.RouteReport));

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        Assert.False(root.GetProperty("found").GetBoolean());
        Assert.Equal(JsonValueKind.Null, root.GetProperty("prefix").ValueKind);
        Assert.Equal(JsonValueKind.Null, root.GetProperty("nextHop").ValueKind);
        Assert.Equal("NoRoute", root.GetProperty("selection").GetString());
    }

    [Fact]
    public void WriteJson_ValidatePolicyReport_WritesIssuesWithStringEnums()
    {
        var report = new ValidatePolicyReport(
            false, "pol-1", 3, PolicyMode.DiagnosticsOnly, true,
            [new PolicyIssueLine("ROUTE_CATCH_ALL", IssueSeverity.Error, "/network/routeExceptions/0/cidr")]);

        var json = Run(w => CliOutput.WriteJson(w, report, CliJsonContext.Default.ValidatePolicyReport));

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        Assert.False(root.GetProperty("valid").GetBoolean());
        Assert.Equal("pol-1", root.GetProperty("policyId").GetString());
        Assert.Equal(3, root.GetProperty("revision").GetInt64());
        Assert.Equal("DiagnosticsOnly", root.GetProperty("mode").GetString());
        Assert.True(root.GetProperty("killSwitch").GetBoolean());
        var issue = root.GetProperty("issues")[0];
        Assert.Equal("ROUTE_CATCH_ALL", issue.GetProperty("code").GetString());
        Assert.Equal("Error", issue.GetProperty("severity").GetString());
        Assert.Equal("/network/routeExceptions/0/cidr", issue.GetProperty("path").GetString());
    }

    [Fact]
    public void WriteJson_EdgeReport_WrapsMachineAndUserReports()
    {
        var machine = new EdgePolicyReport(PolicyHive.Machine, true, true, "fixed_servers", "proxy.corp:8080", false, false, null, null, ["F1"]);
        var user = new EdgePolicyReport(PolicyHive.User, false, false, null, null, false, null, null, null, []);

        var json = Run(w => CliOutput.WriteJson(w, new EdgeReport(machine, user), CliJsonContext.Default.EdgeReport));

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        Assert.Equal("Machine", root.GetProperty("machine").GetProperty("hive").GetString());
        Assert.Equal("fixed_servers", root.GetProperty("machine").GetProperty("proxyMode").GetString());
        Assert.False(root.GetProperty("machine").GetProperty("quicAllowed").GetBoolean());
        Assert.Equal("F1", root.GetProperty("machine").GetProperty("findings")[0].GetString());
        Assert.Equal("User", root.GetProperty("user").GetProperty("hive").GetString());
        Assert.False(root.GetProperty("user").GetProperty("keyPresent").GetBoolean());
    }

    [Fact]
    public void WriteJson_SnapshotWritten_WritesOkPathAndCounts()
    {
        var json = Run(w => CliOutput.WriteJson(w, new SnapshotWritten(true, @"C:\Temp\s.json", 2, 7), CliJsonContext.Default.SnapshotWritten));

        using var doc = JsonDocument.Parse(json);
        Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
        Assert.Equal(@"C:\Temp\s.json", doc.RootElement.GetProperty("path").GetString());
        Assert.Equal(2, doc.RootElement.GetProperty("interfaces").GetInt32());
        Assert.Equal(7, doc.RootElement.GetProperty("routes").GetInt32());
    }

    [Fact]
    public void WriteSnapshot_ParsesBackWithCoreJson()
    {
        var snapshot = Snapshot(Route("10.0.0.0/24"), Route("0.0.0.0/0"));

        var json = Run(w => CliOutput.WriteSnapshot(w, snapshot));

        var parsed = CoreJson.DeserializeSnapshot(Encoding.UTF8.GetBytes(json));
        Assert.Equal(CoreJson.SerializeSnapshot(snapshot), CoreJson.SerializeSnapshot(parsed));
        Assert.Equal(2, parsed.Routes.Count);
        Assert.Contains("\"context\": \"User\"", json, StringComparison.Ordinal);
    }

    [Fact]
    public void WriteDiff_WritesCoreDiffJson()
    {
        var before = Snapshot(Route("10.0.0.0/24"));
        var after = Snapshot(Route("10.0.0.0/24"), Route("10.9.0.0/16"));
        var diff = SnapshotDiffer.Compare(before, after);

        var json = Run(w => CliOutput.WriteDiff(w, diff));

        Assert.Equal(CoreJson.SerializeDiff(diff).Trim(), json.Trim());
        using var doc = JsonDocument.Parse(json);
        var change = doc.RootElement.GetProperty("changes")[0];
        Assert.Equal("Route", change.GetProperty("area").GetString());
        Assert.Equal("Added", change.GetProperty("kind").GetString());
    }

    [Fact]
    public void Output_EndsWithNewline()
    {
        var json = Run(w => CliOutput.WriteSnapshot(w, Snapshot()));

        Assert.EndsWith(Environment.NewLine, json, StringComparison.Ordinal);
    }

    [Fact]
    public void Utf8NoBom_StreamWriter_WritesNoBomAndRawUtf8()
    {
        using var stream = new MemoryStream();
        using (var writer = new StreamWriter(stream, CliOutput.Utf8NoBom, leaveOpen: true))
        {
            CliOutput.WriteError(writer, "IO_ERROR", "File non trovato: caff\u00e8", ExitCodes.InputError);
        }

        var bytes = stream.ToArray();
        Assert.True(bytes.Length > 3);
        Assert.False(bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF);
        Assert.Equal((byte)'{', bytes[0]);
        using var doc = JsonDocument.Parse(bytes);
        Assert.Equal("File non trovato: caff\u00e8", doc.RootElement.GetProperty("message").GetString());
        Assert.Empty(CliOutput.Utf8NoBom.GetPreamble().ToArray());
    }

    [Fact]
    public void WriteJson_NullArguments_Throw()
    {
        var error = new CliError(false, "X", "y");

        Assert.Throws<ArgumentNullException>(() => CliOutput.WriteJson(null!, error, CliJsonContext.Default.CliError));
        Assert.Throws<ArgumentNullException>(() => CliOutput.WriteJson(TextWriter.Null, error, null!));
    }
}
