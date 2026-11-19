using System.Reflection;
using Ntm.Service.Hosting;

namespace Ntm.Service.Tests.Hosting;

public sealed class ServiceCommandLineTests
{
    [Fact]
    public void Parse_NoArguments_ServiceModeWithoutDataDir()
    {
        var result = ServiceCommandLine.Parse([], out var error);

        Assert.Null(error);
        Assert.Equal(new ServiceCommandLine(false, null), result);
    }

    [Fact]
    public void Parse_ConsoleOnly_ConsoleModeWithoutDataDir()
    {
        var result = ServiceCommandLine.Parse(["--console"], out var error);

        Assert.Null(error);
        Assert.Equal(new ServiceCommandLine(true, null), result);
    }

    [Theory]
    [InlineData("--console", "--data-dir", "data")]
    [InlineData("--data-dir", "data", "--console")]
    public void Parse_ConsoleWithDataDir_AnyOrder_DataDirMadeAbsolute(string a, string b, string c)
    {
        var result = ServiceCommandLine.Parse([a, b, c], out var error);

        Assert.Null(error);
        Assert.NotNull(result);
        Assert.True(result.Console);
        Assert.True(Path.IsPathRooted(result.DataDir));
        Assert.Equal(Path.GetFullPath("data"), result.DataDir);
    }

    [Fact]
    public void Parse_AbsoluteDataDir_KeptAsFullPath()
    {
        var dir = Path.Combine(Path.GetTempPath(), "ntm-cli-test", "..", "ntm-data");

        var result = ServiceCommandLine.Parse(["--console", "--data-dir", dir], out var error);

        Assert.Null(error);
        Assert.Equal(Path.GetFullPath(dir), result?.DataDir);
    }

    public static TheoryData<string[]> InvalidArguments() => new()
    {
        new[] { "--unknown" },
        new[] { "--console", "extra" },
        new[] { "console" },
        new[] { "--CONSOLE" },
        new[] { "--data-dir", "x" },
        new[] { "--data-dir" },
        new[] { "--console", "--data-dir" },
        new[] { "--console", "--data-dir", "--console" },
        new[] { "--console", "--data-dir", "" },
        new[] { "--console", "--data-dir", "   " },
        new[] { "--console", "--console" },
        new[] { "--console", "--data-dir", "a", "--data-dir", "b" },
        new[] { "--console", "--data-dir=x" },
        new[] { "--console", "--data-dir", "bad\0path" },
    };

    [Theory]
    [MemberData(nameof(InvalidArguments))]
    public void Parse_InvalidArguments_ReturnsNullWithError(string[] args)
    {
        var result = ServiceCommandLine.Parse(args, out var error);

        Assert.Null(result);
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Fact]
    public void UsageExitCode_Is64()
    {
        Assert.Equal(64, ServiceCommandLine.UsageExitCode);
    }

    [Fact]
    public void ServiceOptions_Defaults_ArePinned()
    {
        var o = new ServiceOptions();

        Assert.Equal(TimeSpan.FromSeconds(10), o.StopRollbackBudget);
        Assert.Equal(TimeSpan.FromSeconds(2), o.ResumeDebounce);
        Assert.Equal(TimeSpan.FromSeconds(2), o.VpnConfirmDelay);
        Assert.Equal(TimeSpan.FromMinutes(5), o.PolicyPollInterval);
        Assert.Equal(2, o.ProbeMaxConcurrency);
        Assert.Equal(TimeSpan.FromSeconds(30), o.ManualProbeMinInterval);
        Assert.Equal(4, o.ProbeBackoffMaxExponent);
        Assert.Equal(500, o.RecentEventsCapacity);
        Assert.Equal(500L * 1024 * 1024, o.LogQuotaBytes);
        Assert.Equal(TimeSpan.FromSeconds(4), o.ReloadReplyTimeout);
        Assert.Equal(TimeSpan.FromSeconds(15), o.ShutdownTimeout);
    }

    [Fact]
    public void AgentVersion_Value_IsServiceAssemblyInformationalVersion()
    {
        var expected = typeof(ServiceOptions).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;

        Assert.False(string.IsNullOrWhiteSpace(AgentVersion.Value));
        Assert.Equal(string.IsNullOrWhiteSpace(expected) ? "0.0.0" : expected, AgentVersion.Value);
    }
}
