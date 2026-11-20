using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using Ntm.Contracts.Dto;
using Ntm.Ui.Resources;

namespace Ntm.Ui.ViewModels;

// Policy tab (FR-06 display, FR-11 read-only): shows what the service reports about the active policy.
// It exposes no command and no public setter: the policy is managed by IT and never changed from here.
public sealed partial class PolicyViewModel : ObservableObject
{
    private static readonly CompositeFormat ValidUntilFormat = CompositeFormat.Parse(Strings.Policy_ValidUntilFormat);

    private readonly TimeProvider _time;

    public PolicyViewModel(TimeProvider time)
    {
        _time = time;
        SetUnavailable();
    }

    [ObservableProperty]
    public partial string RevisionText { get; private set; }

    [ObservableProperty]
    public partial string ModeText { get; private set; }

    [ObservableProperty]
    public partial string ValidityText { get; private set; }

    [ObservableProperty]
    public partial string KillSwitchText { get; private set; }

    [ObservableProperty]
    public partial IReadOnlyList<string> Capabilities { get; private set; }

    [ObservableProperty]
    public partial IReadOnlyList<PolicyRuleRow> Rules { get; private set; }

    // null = service not reachable; status.Policy null = the service has no policy loaded
    internal void Apply(StatusDto? status)
    {
        if (status is null)
        {
            SetUnavailable();
            return;
        }

        ModeText = status.Mode switch
        {
            OperatingMode.DiagnosticsOnly => Strings.State_OperatingMode_DiagnosticsOnly,
            OperatingMode.ApprovedRoutes => Strings.State_OperatingMode_ApprovedRoutes,
            _ => Strings.Common_Unavailable,
        };

        PolicySummaryDto? policy = status.Policy;
        if (policy is null)
        {
            RevisionText = Strings.Policy_Missing;
            ValidityText = Strings.Policy_Missing;
            KillSwitchText = Strings.Common_Unavailable;
            Capabilities = [];
            Rules = [];
            return;
        }

        RevisionText = status.PolicyRevision is { } revision
            ? revision.ToString(CultureInfo.InvariantCulture)
            : Strings.Policy_Missing;
        ValidityText = ValidityOf(policy);
        KillSwitchText = policy.KillSwitch ? Strings.Policy_KillSwitchActive : Strings.Policy_KillSwitchInactive;
        Capabilities = [.. policy.ApprovedCapabilities];
        Rules = [.. policy.RouteExceptionIds.Select(id => new PolicyRuleRow(
            id,
            Strings.Policy_RuleKindRouteException,
            Strings.Policy_RuleSummaryRouteException))];
    }

    private string ValidityOf(PolicySummaryDto policy)
    {
        if (!policy.IsValid)
        {
            return Strings.Policy_Invalid;
        }

        if (policy.ValidUntilUtc is not { } validUntil)
        {
            return Strings.Policy_Valid;
        }

        if (validUntil < _time.GetUtcNow())
        {
            return Strings.Policy_Expired;
        }

        string local = validUntil.ToLocalTime().ToString(Strings.Common_DateTimeFormat, CultureInfo.InvariantCulture);
        return string.Format(CultureInfo.InvariantCulture, ValidUntilFormat, local);
    }

    [MemberNotNull(nameof(RevisionText), nameof(ModeText), nameof(ValidityText), nameof(KillSwitchText), nameof(Capabilities), nameof(Rules))]
    private void SetUnavailable()
    {
        RevisionText = Strings.Common_Unavailable;
        ModeText = Strings.Common_Unavailable;
        ValidityText = Strings.Common_Unavailable;
        KillSwitchText = Strings.Common_Unavailable;
        Capabilities = [];
        Rules = [];
    }
}
