using Ntm.Contracts.Dto;
using Ntm.Ui.Presentation;

namespace Ntm.Ui.Tests;

public class StateLabelsTests
{
    private static readonly string[] ForbiddenWords = ["protett", "sicur", "garantit", "certificat"];

    private static void AssertLabels<T>(Func<T, string> label)
        where T : struct, Enum
    {
        foreach (var value in Enum.GetValues<T>())
        {
            var text = label(value);
            Assert.False(string.IsNullOrWhiteSpace(text), $"{typeof(T).Name}.{value} has no label");
            foreach (var word in ForbiddenWords)
            {
                Assert.DoesNotContain(word, text, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    [Fact]
    public void ServiceState_EveryValue_HasLabel() => AssertLabels<ServiceState>(StateLabels.Label);

    [Fact]
    public void VpnState_EveryValue_HasLabel() => AssertLabels<VpnState>(StateLabels.Label);

    [Fact]
    public void Confidence_EveryValue_HasLabel() => AssertLabels<Confidence>(StateLabels.Label);

    [Fact]
    public void OperatingMode_EveryValue_HasLabel() => AssertLabels<OperatingMode>(StateLabels.Label);

    [Fact]
    public void NetworkIdentityState_EveryValue_HasLabel() => AssertLabels<NetworkIdentityState>(StateLabels.Label);

    [Fact]
    public void HealthState_EveryValue_HasLabel() => AssertLabels<HealthState>(StateLabels.Label);

    [Fact]
    public void EdgePolicyState_EveryValue_HasLabel() => AssertLabels<EdgePolicyState>(StateLabels.Label);

    [Fact]
    public void ProxyState_EveryValue_HasLabel() => AssertLabels<ProxyState>(StateLabels.Label);

    [Fact]
    public void ProbeKind_EveryValue_HasLabel() => AssertLabels<ProbeKind>(StateLabels.Label);

    [Fact]
    public void ProbeOutcome_EveryValue_HasLabel() => AssertLabels<ProbeOutcome>(StateLabels.Label);

    [Fact]
    public void ProbeContext_EveryValue_HasLabel() => AssertLabels<ProbeContext>(StateLabels.Label);

    [Fact]
    public void InterfaceKind_EveryValue_HasLabel() => AssertLabels<InterfaceKind>(StateLabels.Label);

    [Fact]
    public void DiffChange_EveryValue_HasLabel() => AssertLabels<DiffChange>(StateLabels.Label);

    [Fact]
    public void DiffSubject_EveryValue_HasLabel() => AssertLabels<DiffSubject>(StateLabels.Label);

    [Fact]
    public void DiffAttribution_EveryValue_HasLabel() => AssertLabels<DiffAttribution>(StateLabels.Label);

    [Fact]
    public void EventSeverity_EveryValue_HasLabel() => AssertLabels<EventSeverity>(StateLabels.Label);

    [Fact]
    public void Service_Healthy_AvoidsHealthyWording()
    {
        Assert.Equal("Nessuna anomalia rilevata", StateLabels.Label(ServiceState.Healthy));
    }

    [Fact]
    public void Service_UndefinedValue_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => StateLabels.Label((ServiceState)999));
    }

    [Theory]
    [InlineData(Confidence.Low, "Rilevata come connessa (confidenza bassa)")]
    [InlineData(Confidence.Medium, "Rilevata come connessa (confidenza media)")]
    [InlineData(Confidence.High, "Rilevata come connessa (confidenza alta)")]
    public void Vpn_Connected_IncludesConfidence(Confidence confidence, string expected)
    {
        Assert.Equal(expected, StateLabels.Vpn(VpnState.Connected, confidence));
    }

    [Theory]
    [InlineData(VpnState.Disconnected, "Rilevata come non connessa")]
    [InlineData(VpnState.Unknown, "Non determinabile")]
    public void Vpn_NotConnected_OmitsConfidence(VpnState state, string expected)
    {
        Assert.Equal(expected, StateLabels.Vpn(state, Confidence.High));
    }
}
