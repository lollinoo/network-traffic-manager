using Ntm.Contracts.Dto;

namespace Ntm.Ui.Presentation;

// One Italian label per Contracts enum (Resources/Strings.resx, key State_<Enum>_<Value>). An undefined value throws.
public static class StateLabels
{
    // "Rilevata come connessa (confidenza alta)" when connected; the confidence is meaningless otherwise.
    public static string Vpn(VpnState state, Confidence confidence) =>
        state == VpnState.Connected
            ? MessageCatalog.Format("Header_VpnConnectedFormat", Label(confidence))
            : Label(state);

    public static string Label(ServiceState value) => Of(value);

    public static string Label(VpnState value) => Of(value);

    public static string Label(Confidence value) => Of(value);

    public static string Label(OperatingMode value) => Of(value);

    public static string Label(NetworkIdentityState value) => Of(value);

    public static string Label(HealthState value) => Of(value);

    public static string Label(EdgePolicyState value) => Of(value);

    public static string Label(ProxyState value) => Of(value);

    public static string Label(ProbeKind value) => Of(value);

    public static string Label(ProbeOutcome value) => Of(value);

    public static string Label(ProbeContext value) => Of(value);

    public static string Label(InterfaceKind value) => Of(value);

    public static string Label(DiffChange value) => Of(value);

    public static string Label(DiffSubject value) => Of(value);

    public static string Label(DiffAttribution value) => Of(value);

    public static string Label(EventSeverity value) => Of(value);

    private static string Of<T>(T value)
        where T : struct, Enum
    {
        if (!Enum.IsDefined(value))
        {
            throw new ArgumentOutOfRangeException(nameof(value), value, null);
        }

        return MessageCatalog.Text($"State_{typeof(T).Name}_{value}");
    }
}
