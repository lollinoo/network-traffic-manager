using System.Text.Json;
using System.Text.Json.Nodes;
using Ntm.Cli.Commands;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.Ports;
using Ntm.Core.Probes;
using Ntm.Windows.IntegrationTests.TestSupport;

namespace Ntm.Windows.IntegrationTests.Cli;

public sealed class ProbeCommandTests
{
    private static readonly DateTimeOffset Now = new(2000, 1, 1, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task RunAsync_UnknownId_ExitsOneWithProbeNotInPolicyAndRunsNothing()
    {
        var run = await RunAsync(Policy(UserTarget("a")), ["nope"]);

        Assert.Equal(1, run.ExitCode);
        Assert.Empty(run.Runner.Requests);
        Assert.Equal("PROBE_NOT_IN_POLICY", Parse(run.Stdout).GetProperty("code").GetString());
        var envelope = Parse(run.Stderr);
        Assert.False(envelope.GetProperty("ok").GetBoolean());
        Assert.Equal("PROBE_NOT_IN_POLICY", envelope.GetProperty("code").GetString());
    }

    [Fact]
    public async Task RunAsync_KnownAndUnknownId_RunsNothing()
    {
        var run = await RunAsync(Policy(UserTarget("a")), ["a", "nope"]);

        Assert.Equal(1, run.ExitCode);
        Assert.Empty(run.Runner.Requests);
    }

    [Fact]
    public async Task RunAsync_NoTargets_ExitsOneWithNoProbes()
    {
        var run = await RunAsync(Policy(), []);

        Assert.Equal(1, run.ExitCode);
        Assert.Equal("NO_PROBES", Parse(run.Stdout).GetProperty("code").GetString());
        Assert.Equal("NO_PROBES", Parse(run.Stderr).GetProperty("code").GetString());
    }

    [Fact]
    public async Task RunAsync_ServiceContextTarget_ReportsSkippedContextAndNeverRuns()
    {
        var run = await RunAsync(Policy(ServiceTarget("svc"), UserTarget("usr")), []);

        var results = Parse(run.Stdout).GetProperty("results");
        Assert.Equal(["usr"], run.Runner.Requests.Select(r => r.Target.Id));
        Assert.Equal("svc", results[0].GetProperty("id").GetString());
        Assert.Equal("SKIPPED_CONTEXT", results[0].GetProperty("code").GetString());
        Assert.Equal(JsonValueKind.Null, results[0].GetProperty("outcome").ValueKind);
        Assert.Equal("Service", results[0].GetProperty("context").GetString());
        Assert.Equal("PROBE_OK", results[1].GetProperty("code").GetString());
        Assert.Equal(0, run.ExitCode);
    }

    [Fact]
    public async Task RunAsync_OnlyServiceContextIdRequested_SkipsItAndExitsZero()
    {
        var run = await RunAsync(Policy(ServiceTarget("svc")), ["svc"]);

        Assert.Empty(run.Runner.Requests);
        Assert.Equal(0, run.ExitCode);
        Assert.Equal("SKIPPED_CONTEXT", Parse(run.Stdout).GetProperty("results")[0].GetProperty("code").GetString());
    }

    [Fact]
    public async Task RunAsync_AllProbesMeetExpectation_ExitsZeroAndLabelsUserContext()
    {
        var run = await RunAsync(Policy(UserTarget("a"), UserTarget("b")), []);

        Assert.Equal(0, run.ExitCode);
        Assert.Equal("", run.Stderr);
        var doc = Parse(run.Stdout);
        Assert.Equal("User", doc.GetProperty("context").GetString());
        Assert.Equal(JsonValueKind.Null, doc.GetProperty("code").ValueKind);
        var results = doc.GetProperty("results");
        Assert.Equal(2, results.GetArrayLength());
        foreach (var result in results.EnumerateArray())
        {
            Assert.Equal("User", result.GetProperty("context").GetString());
            Assert.Equal("ProbeOk", result.GetProperty("outcome").GetString());
            Assert.Equal("PROBE_OK", result.GetProperty("code").GetString());
            Assert.Equal(12, result.GetProperty("elapsedMs").GetInt64());
            Assert.True(result.GetProperty("meetsExpectation").GetBoolean());
        }
    }

    [Fact]
    public async Task RunAsync_ProbeFailsExpectation_ExitsOneAndStillRunsTheRest()
    {
        var runner = new FakeRunner { Outcomes = { ["a"] = ProbeOutcome.DnsFailure } };

        var run = await RunAsync(Policy(UserTarget("a"), UserTarget("b")), [], runner);

        Assert.Equal(1, run.ExitCode);
        Assert.Equal(["a", "b"], runner.Requests.Select(r => r.Target.Id));
        var results = Parse(run.Stdout).GetProperty("results");
        Assert.Equal("DNS_FAILURE", results[0].GetProperty("code").GetString());
        Assert.False(results[0].GetProperty("meetsExpectation").GetBoolean());
        Assert.True(results[1].GetProperty("meetsExpectation").GetBoolean());
    }

    [Fact]
    public async Task RunAsync_UnreachableTargetThatFails_MeetsExpectation()
    {
        var runner = new FakeRunner { Outcomes = { ["blocked"] = ProbeOutcome.TcpRefused } };

        var run = await RunAsync(Policy(UserTarget("blocked", "Unreachable")), [], runner);

        Assert.Equal(0, run.ExitCode);
    }

    [Fact]
    public async Task RunAsync_IdsRequested_RunsOnlyThoseInRequestedOrderWithoutDuplicates()
    {
        var run = await RunAsync(Policy(UserTarget("a"), UserTarget("b"), UserTarget("c")), ["c", "a", "c"]);

        Assert.Equal(["c", "a"], run.Runner.Requests.Select(r => r.Target.Id));
        Assert.Equal(0, run.ExitCode);
    }

    [Fact]
    public async Task RunAsync_Targets_UsePolicyTimeoutAndProxyOnlyWhenViaProxy()
    {
        var policy = Policy(UserTarget("direct"), UserTarget("proxied", viaProxy: true));
        policy["browser"]!["proxyExpected"] = true;
        policy["browser"]!["approvedProxyEndpoint"] = "proxy.example.invalid:3128";

        var run = await RunAsync(policy, []);

        Assert.Equal(0, run.ExitCode);
        Assert.All(run.Runner.Requests, r => Assert.Equal(TimeSpan.FromSeconds(5), r.Timeout));
        Assert.Null(run.Runner.Requests[0].Proxy);
        Assert.Equal(new ProxyEndpoint("proxy.example.invalid", 3128), run.Runner.Requests[1].Proxy);
    }

    [Fact]
    public async Task RunAsync_KillSwitchOn_StillRunsProbes()
    {
        var policy = Load(Policy(UserTarget("a")));
        Assert.True(policy.Policy!.KillSwitch);

        var run = await RunAsync(policy, []);

        Assert.Equal(0, run.ExitCode);
        Assert.Single(run.Runner.Requests);
    }

    [Fact]
    public async Task RunAsync_InvalidPolicy_ExitsOneWithPolicyCodeAndRunsNothing()
    {
        var run = await RunAsync(new JsonObject { ["schemaVersion"] = 99 }, []);

        Assert.Equal(1, run.ExitCode);
        Assert.Empty(run.Runner.Requests);
        Assert.Equal("POLICY_INVALID", Parse(run.Stdout).GetProperty("code").GetString());
        Assert.Equal("POLICY_INVALID", Parse(run.Stderr).GetProperty("code").GetString());
    }

    [Fact]
    public async Task RunAsync_MissingPolicy_ExitsOneWithNoApproval()
    {
        var missing = PolicyLoader.Load(new PolicySourceData(PolicySourceStatus.NotFound, default, SignatureStatus.NotPresent), null, Now);

        var run = await RunAsync(missing, []);

        Assert.Equal(1, run.ExitCode);
        Assert.Equal("NO_APPROVAL", Parse(run.Stdout).GetProperty("code").GetString());
        Assert.Equal("NO_APPROVAL", Parse(run.Stderr).GetProperty("code").GetString());
    }

    [Fact]
    public async Task RunAsync_CancelledToken_PropagatesCancellation()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        var command = new ProbeCommand(new FakePolicy(Load(Policy(UserTarget("a")))), new CancellingRunner(), new StringWriter(), new StringWriter());

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => command.RunAsync([], cts.Token));
    }

    private static async Task<Run> RunAsync(JsonObject policy, string[] ids, FakeRunner? runner = null) =>
        await RunAsync(Load(policy), ids, runner);

    private static async Task<Run> RunAsync(PolicyValidationResult policy, string[] ids, FakeRunner? runner = null)
    {
        runner ??= new FakeRunner();
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var exit = await new ProbeCommand(new FakePolicy(policy), runner, stdout, stderr).RunAsync(ids, TestContext.Current.CancellationToken);
        return new Run(exit, stdout.ToString(), stderr.ToString(), runner);
    }

    private static PolicyValidationResult Load(JsonObject policy) =>
        PolicyLoader.Load(new PolicySourceData(PolicySourceStatus.Ok, JsonSerializer.SerializeToUtf8Bytes(policy), SignatureStatus.NotPresent), null, Now);

    // The inert SPEC 9.1 example with its health targets replaced.
    private static JsonObject Policy(params JsonObject[] targets)
    {
        var root = JsonNode.Parse(File.ReadAllBytes(RepoRoot.Combine("policies", "examples", "approved-routes-inert.json")))!.AsObject();
        root["health"]!["targets"] = new JsonArray([.. targets]);
        return root;
    }

    private static JsonObject UserTarget(string id, string expect = "Reachable", bool viaProxy = false) => Target(id, "User", expect, viaProxy);

    private static JsonObject ServiceTarget(string id) => Target(id, "Service", "Reachable", false);

    private static JsonObject Target(string id, string context, string expect, bool viaProxy)
    {
        var target = new JsonObject
        {
            ["id"] = id,
            ["owner"] = "X",
            ["protocol"] = "Https",
            ["host"] = "x-service.example.invalid",
            ["port"] = 443,
            ["path"] = "/",
            ["context"] = context,
            ["expect"] = expect,
        };
        if (viaProxy)
        {
            target["viaProxy"] = true;
        }

        return target;
    }

    private static JsonElement Parse(string json) => JsonDocument.Parse(json).RootElement;

    private sealed record Run(int ExitCode, string Stdout, string Stderr, FakeRunner Runner);

    private sealed class FakePolicy(PolicyValidationResult result) : IPolicyProvider
    {
        public Task<PolicyValidationResult> LoadAsync(CancellationToken ct) => Task.FromResult(result);
    }

    private sealed class FakeRunner : IProbeRunner
    {
        public List<ProbeRequest> Requests { get; } = [];

        public Dictionary<string, ProbeOutcome> Outcomes { get; } = [];

        public Task<ProbeResult> RunAsync(ProbeRequest request, CancellationToken ct)
        {
            Requests.Add(request);
            var outcome = Outcomes.GetValueOrDefault(request.Target.Id, ProbeOutcome.ProbeOk);
            return Task.FromResult(new ProbeResult(request.Target.Id, ExecutionContextKind.User, outcome, null, null, TimeSpan.FromMilliseconds(12), Now));
        }
    }

    private sealed class CancellingRunner : IProbeRunner
    {
        public Task<ProbeResult> RunAsync(ProbeRequest request, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            throw new InvalidOperationException("unreachable");
        }
    }
}
