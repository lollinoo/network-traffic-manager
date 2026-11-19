using Ntm.Core.Codes;
using Ntm.Core.Policy;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Policy;

// policies/examples/*.json is linked into the output folder (see Ntm.Core.Tests.csproj).
public class ExamplePolicyTests
{
    private static readonly string ExamplesDirectory = Path.Combine(AppContext.BaseDirectory, "policies", "examples");

    public static TheoryData<string> ExampleFiles
        => [.. Directory.EnumerateFiles(ExamplesDirectory, "*.json").Select(path => Path.GetFileName(path)).Order(StringComparer.Ordinal)];

    private static PolicyValidationResult Load(byte[] bytes)
        => PolicyLoader.Load(new PolicySourceData(PolicySourceStatus.Ok, bytes, SignatureStatus.NotPresent), null, PolicyFactory.DefaultNowUtc);

    // An ApprovedRoutes cap, so the GPO cap cannot mask a non-inert example.
    private static ModeDecision Resolve(PolicyValidationResult result)
        => ModeResolver.Resolve(result, new AdminOverrides(false, PolicyMode.ApprovedRoutes), PolicyFactory.DefaultNowUtc);

    [Theory]
    [MemberData(nameof(ExampleFiles))]
    public void Load_Example_Valid(string fileName)
    {
        var result = Load(File.ReadAllBytes(Path.Combine(ExamplesDirectory, fileName)));

        Assert.True(result.IsValid, string.Join(", ", result.Issues.Select(issue => $"{issue.Code} {issue.Path}")));
    }

    [Theory]
    [MemberData(nameof(ExampleFiles))]
    public void Resolve_Example_DiagnosticsOnly(string fileName)
    {
        var decision = Resolve(Load(File.ReadAllBytes(Path.Combine(ExamplesDirectory, fileName))));

        Assert.Equal(PolicyMode.DiagnosticsOnly, decision.EffectiveMode);
        Assert.Equal(ModeReason.KillSwitch, decision.Reason);
        Assert.Equal(NtmStatusCode.NoApproval, decision.Code);
    }

    // The kill switch is not the only guard: the example authorization expired in 2000.
    [Fact]
    public void Resolve_ApprovedRoutesExampleWithKillSwitchOff_AuthorizationExpired()
    {
        var bytes = File.ReadAllBytes(Path.Combine(ExamplesDirectory, "approved-routes-inert.json")).With("/killSwitch", false);

        var decision = Resolve(Load(bytes));

        Assert.Equal(PolicyMode.DiagnosticsOnly, decision.EffectiveMode);
        Assert.Equal(ModeReason.AuthorizationExpired, decision.Reason);
    }

    [Fact]
    public void Load_ApprovedRoutesExample_HasOneRouteExceptionThatIsNotActive()
    {
        var policy = Load(File.ReadAllBytes(Path.Combine(ExamplesDirectory, "approved-routes-inert.json"))).Policy!;

        var route = Assert.Single(policy.Network.RouteExceptions);
        Assert.False(route.IsActiveAt(PolicyFactory.DefaultNowUtc));
        Assert.Equal(PolicyMode.ApprovedRoutes, policy.Mode);
    }
}
