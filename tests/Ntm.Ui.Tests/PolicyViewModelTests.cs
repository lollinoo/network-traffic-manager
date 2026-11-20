using System.Globalization;
using System.Text;
using System.Windows.Input;
using Microsoft.Extensions.Time.Testing;
using Ntm.Contracts.Dto;
using Ntm.Ui.Resources;
using Ntm.Ui.Tests.Fakes;
using Ntm.Ui.ViewModels;

namespace Ntm.Ui.Tests;

public sealed class PolicyViewModelTests
{
    private static readonly CompositeFormat ValidUntilFormat = CompositeFormat.Parse(Strings.Policy_ValidUntilFormat);

    private readonly FakeTimeProvider _time = new(TestData.Now);

    private PolicyViewModel Create() => new(_time);

    private static string ValidUntil(DateTimeOffset value) =>
        string.Format(
            CultureInfo.InvariantCulture,
            ValidUntilFormat,
            value.ToLocalTime().ToString(Strings.Common_DateTimeFormat, CultureInfo.InvariantCulture));

    [Fact]
    public void New_BeforeAnyStatus_ShowsUnavailable()
    {
        var vm = Create();

        Assert.Equal(Strings.Common_Unavailable, vm.RevisionText);
        Assert.Equal(Strings.Common_Unavailable, vm.ModeText);
        Assert.Equal(Strings.Common_Unavailable, vm.ValidityText);
        Assert.Equal(Strings.Common_Unavailable, vm.KillSwitchText);
        Assert.Empty(vm.Capabilities);
        Assert.Empty(vm.Rules);
    }

    [Fact]
    public void Apply_NullStatus_ShowsUnavailableAndClearsLists()
    {
        var vm = Create();
        vm.Apply(TestData.Status() with { Policy = TestData.Policy(routeExceptionIds: ["x-route"]) });

        vm.Apply(null);

        Assert.Equal(Strings.Common_Unavailable, vm.ValidityText);
        Assert.Equal(Strings.Common_Unavailable, vm.RevisionText);
        Assert.Empty(vm.Rules);
    }

    [Fact]
    public void Apply_PolicyMissing_ShowsAssente()
    {
        var vm = Create();

        vm.Apply(TestData.StatusPolicyMissing());

        Assert.Equal(Strings.Policy_Missing, vm.ValidityText);
        Assert.Equal(Strings.Policy_Missing, vm.RevisionText);
        Assert.Equal(Strings.State_OperatingMode_DiagnosticsOnly, vm.ModeText);
        Assert.Equal(Strings.Common_Unavailable, vm.KillSwitchText);
        Assert.Empty(vm.Capabilities);
        Assert.Empty(vm.Rules);
    }

    [Fact]
    public void Apply_PolicyInvalid_ShowsNonValida()
    {
        var vm = Create();

        vm.Apply(TestData.StatusPolicyInvalid());

        Assert.Equal(Strings.Policy_Invalid, vm.ValidityText);
    }

    [Fact]
    public void Apply_InvalidAndExpired_InvalidWins()
    {
        var vm = Create();

        vm.Apply(TestData.Status() with { Policy = TestData.Policy(isValid: false, validUntilUtc: TestData.Now.AddDays(-1)) });

        Assert.Equal(Strings.Policy_Invalid, vm.ValidityText);
    }

    [Fact]
    public void Apply_PolicyExpired_ShowsScaduta()
    {
        var vm = Create();

        vm.Apply(TestData.StatusPolicyExpired());

        Assert.Equal(Strings.Policy_Expired, vm.ValidityText);
    }

    [Fact]
    public void Apply_ValidUntilEqualsNow_IsNotExpired()
    {
        var vm = Create();

        vm.Apply(TestData.Status() with { Policy = TestData.Policy(validUntilUtc: TestData.Now) });

        Assert.Equal(ValidUntil(TestData.Now), vm.ValidityText);
    }

    [Fact]
    public void Apply_ValidPolicy_ShowsValidityDateRevisionAndMode()
    {
        var vm = Create();
        var status = TestData.Status() with { PolicyRevision = 7, Mode = OperatingMode.ApprovedRoutes };

        vm.Apply(status with { Policy = TestData.Policy() });

        Assert.Equal(ValidUntil(TestData.Now.AddDays(30)), vm.ValidityText);
        Assert.Equal("7", vm.RevisionText);
        Assert.Equal(Strings.State_OperatingMode_ApprovedRoutes, vm.ModeText);
    }

    [Fact]
    public void Apply_ValidPolicyWithoutExpiry_ShowsValida()
    {
        var vm = Create();
        var policy = TestData.Policy() with { ValidUntilUtc = null };

        vm.Apply(TestData.Status() with { Policy = policy });

        Assert.Equal(Strings.Policy_Valid, vm.ValidityText);
    }

    [Fact]
    public void Apply_ClockAdvancesPastExpiry_NextApplyShowsScaduta()
    {
        var vm = Create();
        var status = TestData.Status() with { Policy = TestData.Policy(validUntilUtc: TestData.Now.AddHours(1)) };
        vm.Apply(status);
        Assert.NotEqual(Strings.Policy_Expired, vm.ValidityText);

        _time.Advance(TimeSpan.FromHours(2));
        vm.Apply(status);

        Assert.Equal(Strings.Policy_Expired, vm.ValidityText);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Apply_KillSwitch_ShowsMatchingText(bool killSwitch)
    {
        var vm = Create();

        vm.Apply(TestData.Status() with { Policy = TestData.Policy(killSwitch: killSwitch) });

        var expected = killSwitch ? Strings.Policy_KillSwitchActive : Strings.Policy_KillSwitchInactive;
        Assert.Equal(expected, vm.KillSwitchText);
    }

    [Fact]
    public void Apply_Capabilities_AreListedVerbatim()
    {
        var vm = Create();
        var policy = TestData.Policy() with { ApprovedCapabilities = ["ApprovedRoutes"] };

        vm.Apply(TestData.Status() with { Policy = policy });

        Assert.Equal(["ApprovedRoutes"], vm.Capabilities);
    }

    [Fact]
    public void Apply_RouteExceptionIds_BecomeReadOnlyRulesInOrder()
    {
        var vm = Create();

        vm.Apply(TestData.Status() with { Policy = TestData.Policy(routeExceptionIds: ["x-service", "y-service"]) });

        Assert.Equal(["x-service", "y-service"], vm.Rules.Select(r => r.Id));
        Assert.All(vm.Rules, r => Assert.False(string.IsNullOrWhiteSpace(r.Kind)));
        Assert.All(vm.Rules, r => Assert.False(string.IsNullOrWhiteSpace(r.Summary)));
    }

    [Fact]
    public void Apply_PolicyWithoutRules_ClearsRulesFromPreviousStatus()
    {
        var vm = Create();
        vm.Apply(TestData.Status() with { Policy = TestData.Policy(routeExceptionIds: ["x-service"]) });

        vm.Apply(TestData.Status() with { Policy = TestData.Policy() });

        Assert.Empty(vm.Rules);
    }

    [Fact]
    public void Apply_Changes_RaisePropertyChanged()
    {
        var vm = Create();
        var raised = new List<string?>();
        vm.PropertyChanged += (_, e) => raised.Add(e.PropertyName);

        vm.Apply(TestData.Status() with { PolicyRevision = 3, Policy = TestData.Policy(routeExceptionIds: ["x-service"]) });

        Assert.Contains(nameof(PolicyViewModel.RevisionText), raised);
        Assert.Contains(nameof(PolicyViewModel.ValidityText), raised);
        Assert.Contains(nameof(PolicyViewModel.KillSwitchText), raised);
        Assert.Contains(nameof(PolicyViewModel.Rules), raised);
    }

    [Fact]
    public void PolicyViewModel_Surface_ExposesNoCommandAndNoSetter()
    {
        var properties = typeof(PolicyViewModel).GetProperties();

        Assert.DoesNotContain(properties, p => typeof(ICommand).IsAssignableFrom(p.PropertyType));
        Assert.All(
            properties,
            p => Assert.True(p.SetMethod is null || !p.SetMethod.IsPublic, $"{p.Name} must not have a public setter"));
    }
}
