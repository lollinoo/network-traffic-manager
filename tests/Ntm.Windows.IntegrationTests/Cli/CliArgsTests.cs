using Ntm.Cli;

namespace Ntm.Windows.IntegrationTests.Cli;

public class CliArgsTests
{
    private static CliArgs ParseOk(params string[] args)
    {
        CliParseResult result = CliArgs.Parse(args);
        Assert.True(result.IsOk, result.ErrorMessage);
        Assert.NotNull(result.Args);
        Assert.Null(result.ErrorCode);
        return result.Args;
    }

    private static void AssertUsageError(params string[] args)
    {
        CliParseResult result = CliArgs.Parse(args);
        Assert.False(result.IsOk);
        Assert.Null(result.Args);
        Assert.Equal("USAGE_ERROR", result.ErrorCode);
        Assert.False(string.IsNullOrWhiteSpace(result.ErrorMessage));
    }

    [Fact]
    public void ExitCodes_HaveDocumentedValues()
    {
        Assert.Equal(0, ExitCodes.Ok);
        Assert.Equal(1, ExitCodes.Negative);
        Assert.Equal(2, ExitCodes.Usage);
        Assert.Equal(3, ExitCodes.InputError);
        Assert.Equal(4, ExitCodes.Internal);
    }

    [Fact]
    public void Parse_Snapshot_NoOut()
    {
        CliArgs args = ParseOk("snapshot");

        Assert.Equal(CliVerb.Snapshot, args.Verb);
        Assert.Null(args.OutPath);
        Assert.Empty(args.Positionals);
        Assert.Empty(args.ProbeIds);
    }

    [Fact]
    public void Parse_SnapshotWithOut_CapturesPath()
    {
        CliArgs args = ParseOk("snapshot", "--out", @"C:\temp\snap.json");

        Assert.Equal(CliVerb.Snapshot, args.Verb);
        Assert.Equal(@"C:\temp\snap.json", args.OutPath);
    }

    [Fact]
    public void Parse_SnapshotOutMissingValue_IsUsageError()
    {
        AssertUsageError("snapshot", "--out");
    }

    [Fact]
    public void Parse_SnapshotOutFollowedByOption_IsUsageError()
    {
        AssertUsageError("snapshot", "--out", "--id");
    }

    [Fact]
    public void Parse_SnapshotOutRepeated_IsUsageError()
    {
        AssertUsageError("snapshot", "--out", "a.json", "--out", "b.json");
    }

    [Fact]
    public void Parse_SnapshotWithPositional_IsUsageError()
    {
        AssertUsageError("snapshot", "extra.json");
    }

    [Fact]
    public void Parse_Diff_CapturesTwoPositionals()
    {
        CliArgs args = ParseOk("diff", "a.json", "b.json");

        Assert.Equal(CliVerb.Diff, args.Verb);
        Assert.Equal(["a.json", "b.json"], args.Positionals);
        Assert.Null(args.OutPath);
    }

    [Theory]
    [InlineData("diff")]
    [InlineData("diff", "a.json")]
    [InlineData("diff", "a.json", "b.json", "c.json")]
    public void Parse_DiffWrongPositionalCount_IsUsageError(params string[] args)
    {
        AssertUsageError(args);
    }

    [Fact]
    public void Parse_RouteIPv4_CapturesDestination()
    {
        CliArgs args = ParseOk("route", "10.20.30.40");

        Assert.Equal(CliVerb.Route, args.Verb);
        Assert.Equal(["10.20.30.40"], args.Positionals);
    }

    [Fact]
    public void Parse_RouteIPv6_CapturesDestination()
    {
        CliArgs args = ParseOk("route", "2001:db8::1");

        Assert.Equal(["2001:db8::1"], args.Positionals);
    }

    [Theory]
    [InlineData("route")]
    [InlineData("route", "10.0.0.1", "10.0.0.2")]
    public void Parse_RouteWrongPositionalCount_IsUsageError(params string[] args)
    {
        AssertUsageError(args);
    }

    [Fact]
    public void Parse_ValidatePolicy_CapturesFile()
    {
        CliArgs args = ParseOk("validate-policy", @"C:\policies\policy.json");

        Assert.Equal(CliVerb.ValidatePolicy, args.Verb);
        Assert.Equal([@"C:\policies\policy.json"], args.Positionals);
    }

    [Theory]
    [InlineData("validate-policy")]
    [InlineData("validate-policy", "a.json", "b.json")]
    public void Parse_ValidatePolicyWrongPositionalCount_IsUsageError(params string[] args)
    {
        AssertUsageError(args);
    }

    [Fact]
    public void Parse_ProbeWithoutIds_RunsAll()
    {
        CliArgs args = ParseOk("probe");

        Assert.Equal(CliVerb.Probe, args.Verb);
        Assert.Empty(args.ProbeIds);
        Assert.Empty(args.Positionals);
    }

    [Fact]
    public void Parse_ProbeRepeatedId_PreservesOrder()
    {
        CliArgs args = ParseOk("probe", "--id", "t1", "--id", "t2", "--id", "t3");

        Assert.Equal(["t1", "t2", "t3"], args.ProbeIds);
    }

    [Fact]
    public void Parse_ProbeIdMissingValue_IsUsageError()
    {
        AssertUsageError("probe", "--id");
    }

    [Fact]
    public void Parse_ProbeIdFollowedByOption_IsUsageError()
    {
        AssertUsageError("probe", "--id", "--id", "t1");
    }

    [Fact]
    public void Parse_ProbeWithPositional_IsUsageError()
    {
        AssertUsageError("probe", "t1");
    }

    [Fact]
    public void Parse_Edge_NoArguments()
    {
        CliArgs args = ParseOk("edge");

        Assert.Equal(CliVerb.Edge, args.Verb);
        Assert.Empty(args.Positionals);
        Assert.Empty(args.ProbeIds);
        Assert.Null(args.OutPath);
    }

    [Fact]
    public void Parse_EdgeWithPositional_IsUsageError()
    {
        AssertUsageError("edge", "machine");
    }

    [Theory]
    [InlineData("help")]
    [InlineData("--help")]
    public void Parse_HelpForms_ReturnHelp(string verb)
    {
        Assert.Equal(CliVerb.Help, ParseOk(verb).Verb);
    }

    [Fact]
    public void Parse_Version_ReturnsVersion()
    {
        Assert.Equal(CliVerb.Version, ParseOk("--version").Verb);
    }

    [Theory]
    [InlineData("help", "snapshot")]
    [InlineData("--help", "--out")]
    [InlineData("--version", "x")]
    public void Parse_HelpOrVersionWithExtraArguments_IsUsageError(params string[] args)
    {
        AssertUsageError(args);
    }

    [Fact]
    public void Parse_NoArguments_IsUsageError()
    {
        AssertUsageError();
    }

    [Theory]
    [InlineData("frobnicate")]
    [InlineData("")]
    [InlineData("SNAPSHOT")]
    [InlineData("version")]
    [InlineData("-h")]
    public void Parse_UnknownVerb_IsUsageError(string verb)
    {
        AssertUsageError(verb);
    }

    [Theory]
    [InlineData("snapshot", "--bogus")]
    [InlineData("diff", "a.json", "b.json", "--bogus")]
    [InlineData("route", "10.0.0.1", "-x")]
    [InlineData("probe", "--bogus", "x")]
    [InlineData("edge", "--bogus")]
    [InlineData("snapshot", "--help")]
    public void Parse_UnknownOption_IsUsageError(params string[] args)
    {
        AssertUsageError(args);
    }

    [Theory]
    [InlineData("diff", "a.json", "b.json", "--out", "x.json")]
    [InlineData("route", "10.0.0.1", "--id", "t1")]
    [InlineData("validate-policy", "p.json", "--out", "x.json")]
    [InlineData("probe", "--out", "x.json")]
    [InlineData("snapshot", "--id", "t1")]
    [InlineData("edge", "--id", "t1")]
    public void Parse_OptionOnWrongVerb_IsUsageError(params string[] args)
    {
        AssertUsageError(args);
    }

    [Fact]
    public void Parse_UsageErrorMessage_NamesTheProblem()
    {
        CliParseResult unknownVerb = CliArgs.Parse(["frobnicate"]);
        CliParseResult wrongVerb = CliArgs.Parse(["route", "10.0.0.1", "--id", "t1"]);

        Assert.Contains("frobnicate", unknownVerb.ErrorMessage, StringComparison.Ordinal);
        Assert.Contains("--id", wrongVerb.ErrorMessage, StringComparison.Ordinal);
    }
}
