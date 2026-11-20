using Ntm.Core.Policy;
using Ntm.Windows.Policy;

namespace Ntm.Windows.IntegrationTests.Policy;

public class AdminRegistrySettingsReaderTests
{
    [Theory]
    [InlineData(null, false)]
    [InlineData(0, false)]
    [InlineData(1, true)]
    [InlineData(2, true)]
    [InlineData(-1, true)]
    [InlineData("1", true)]
    [InlineData("0", true)]
    [InlineData(1L, true)]
    [InlineData(0L, true)]
    public void Parse_KillSwitchValue_MapsToFlag(object? killSwitch, bool expected)
    {
        Assert.Equal(expected, AdminRegistrySettingsReader.Parse(killSwitch, null).KillSwitch);
    }

    [Fact]
    public void Parse_KillSwitchBinary_FailsClosedToTrue()
    {
        Assert.True(AdminRegistrySettingsReader.Parse(new byte[] { 0, 0, 0, 0 }, null).KillSwitch);
    }

    [Theory]
    [InlineData(null, PolicyMode.DiagnosticsOnly)]
    [InlineData("ApprovedRoutes", PolicyMode.ApprovedRoutes)]
    [InlineData("approvedroutes", PolicyMode.DiagnosticsOnly)]
    [InlineData(" ApprovedRoutes", PolicyMode.DiagnosticsOnly)]
    [InlineData("DiagnosticsOnly", PolicyMode.DiagnosticsOnly)]
    [InlineData("", PolicyMode.DiagnosticsOnly)]
    [InlineData(5, PolicyMode.DiagnosticsOnly)]
    [InlineData(1, PolicyMode.DiagnosticsOnly)]
    public void Parse_MaxModeValue_OnlyExactApprovedRoutesRaisesCap(object? maxMode, PolicyMode expected)
    {
        Assert.Equal(expected, AdminRegistrySettingsReader.Parse(null, maxMode).MaxMode);
    }

    [Fact]
    public void Parse_BothAbsent_EqualsDefault()
    {
        Assert.Equal(AdminOverrides.Default, AdminRegistrySettingsReader.Parse(null, null));
    }

    [Fact]
    public void Parse_KillSwitchAndApprovedRoutes_BothApplied()
    {
        var result = AdminRegistrySettingsReader.Parse(1, "ApprovedRoutes");

        Assert.True(result.KillSwitch);
        Assert.Equal(PolicyMode.ApprovedRoutes, result.MaxMode);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Read_LiveMachine_DoesNotThrow()
    {
        var result = Record.Exception(() => new AdminRegistrySettingsReader().Read());

        Assert.Null(result);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Read_LiveMachineWithoutGpo_ReturnsDefaultOrConfiguredValues()
    {
        var overrides = new AdminRegistrySettingsReader().Read();

        Assert.NotNull(overrides);
        Assert.True(Enum.IsDefined(overrides.MaxMode));
    }
}
