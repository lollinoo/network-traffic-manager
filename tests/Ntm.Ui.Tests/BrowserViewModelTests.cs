using Ntm.Contracts.Dto;
using Ntm.Ui.Presentation;
using Ntm.Ui.Resources;
using Ntm.Ui.Tests.Fakes;
using Ntm.Ui.ViewModels;

namespace Ntm.Ui.Tests;

public sealed class BrowserViewModelTests
{
    [Fact]
    public void New_BeforeAnyStatus_ShowsUnavailable()
    {
        var vm = new BrowserViewModel();

        Assert.Equal(Strings.Common_Unavailable, vm.EdgePolicyText);
        Assert.Equal(Strings.Common_Unavailable, vm.ProxyText);
        Assert.Null(vm.ProxyWarning);
    }

    [Theory]
    [InlineData(EdgePolicyState.Configured, "Configurata")]
    [InlineData(EdgePolicyState.NotConfigured, "Non configurata")]
    [InlineData(EdgePolicyState.Unknown, "Non determinabile")]
    public void Apply_EdgePolicyState_ShowsItsLabel(EdgePolicyState state, string expected)
    {
        var vm = new BrowserViewModel();

        vm.Apply(TestData.Status() with { EdgePolicy = state, Proxy = ProxyState.Unknown });

        Assert.Equal(expected, vm.EdgePolicyText);
        Assert.Equal(StateLabels.Label(state), vm.EdgePolicyText);
    }

    [Theory]
    [InlineData(ProxyState.Reachable, "Raggiungibile")]
    [InlineData(ProxyState.Unreachable, "Non raggiungibile")]
    [InlineData(ProxyState.NotConfigured, "Non configurato")]
    [InlineData(ProxyState.Unknown, "Non determinabile")]
    public void Apply_ProxyStateExpected_ShowsItsLabel(ProxyState state, string expected)
    {
        var vm = new BrowserViewModel();

        vm.Apply(TestData.Status() with { Proxy = state });

        Assert.True(vm.ProxyExpected);
        Assert.Equal(expected, vm.ProxyText);
        Assert.Equal(StateLabels.Label(state), vm.ProxyText);
    }

    [Fact]
    public void Apply_ProxyNotExpected_ShowsNotExpectedByPolicy()
    {
        var vm = new BrowserViewModel();

        vm.Apply(TestData.Status() with { Proxy = ProxyState.NotExpected });

        Assert.False(vm.ProxyExpected);
        Assert.Equal(Strings.Browser_ProxyNotExpected, vm.ProxyText);
        Assert.Equal("Proxy non previsto dalla policy", vm.ProxyText);
        Assert.Null(vm.ProxyWarning);
    }

    [Fact]
    public void Apply_ProxyUnreachable_ShowsProxyUnavailableWarning()
    {
        var vm = new BrowserViewModel();

        vm.Apply(TestData.StatusDegraded());

        var warning = vm.ProxyWarning;
        Assert.NotNull(warning);
        Assert.Equal(MessageCatalog.For("PROXY_UNAVAILABLE"), warning);
        Assert.Equal(MessageSeverity.Warning, warning.Severity);
    }

    [Fact]
    public void Apply_ProxyReachable_HasNoWarning()
    {
        var vm = new BrowserViewModel();

        vm.Apply(TestData.StatusHealthy());

        Assert.Equal("Configurata", vm.EdgePolicyText);
        Assert.Equal("Raggiungibile", vm.ProxyText);
        Assert.Null(vm.ProxyWarning);
    }

    [Fact]
    public void Apply_NullStatus_ClearsToUnavailable()
    {
        var vm = new BrowserViewModel();
        vm.Apply(TestData.StatusDegraded());

        vm.Apply(null);

        Assert.Equal(Strings.Common_Unavailable, vm.EdgePolicyText);
        Assert.Equal(Strings.Common_Unavailable, vm.ProxyText);
        Assert.True(vm.ProxyExpected);
        Assert.Null(vm.ProxyWarning);
    }

    [Fact]
    public void Apply_AfterNotExpected_RestoresExpectedWhenProxyReturns()
    {
        var vm = new BrowserViewModel();
        vm.Apply(TestData.Status() with { Proxy = ProxyState.NotExpected });

        vm.Apply(TestData.Status() with { Proxy = ProxyState.Reachable });

        Assert.True(vm.ProxyExpected);
        Assert.Equal("Raggiungibile", vm.ProxyText);
    }

    [Fact]
    public void Apply_Status_RaisesPropertyChangedForTextProperties()
    {
        var vm = new BrowserViewModel();
        var changed = new List<string?>();
        vm.PropertyChanged += (_, e) => changed.Add(e.PropertyName);

        vm.Apply(TestData.StatusHealthy());

        Assert.Contains(nameof(BrowserViewModel.EdgePolicyText), changed);
        Assert.Contains(nameof(BrowserViewModel.ProxyText), changed);
    }

    [Fact]
    public void Type_ExposesNoCommand()
    {
        Assert.DoesNotContain(
            typeof(BrowserViewModel).GetProperties(),
            property => typeof(System.Windows.Input.ICommand).IsAssignableFrom(property.PropertyType));
    }
}
