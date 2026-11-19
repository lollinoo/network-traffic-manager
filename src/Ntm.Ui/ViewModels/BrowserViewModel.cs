using System.Diagnostics.CodeAnalysis;
using CommunityToolkit.Mvvm.ComponentModel;
using Ntm.Contracts.Dto;
using Ntm.Ui.Presentation;
using Ntm.Ui.Resources;

namespace Ntm.Ui.ViewModels;

// Browser tab (FR-12 display): Edge machine-scope proxy policy and the approved proxy, as reported by the service.
// Display only: no command, no setter reachable from the view.
public sealed partial class BrowserViewModel : ObservableObject
{
    public BrowserViewModel()
    {
        SetUnavailable();
    }

    [ObservableProperty]
    public partial string EdgePolicyText { get; private set; }

    [ObservableProperty]
    public partial string ProxyText { get; private set; }

    // false = the policy does not foresee a proxy (ProxyText then says so)
    [ObservableProperty]
    public partial bool ProxyExpected { get; private set; }

    // PROXY_UNAVAILABLE (T11), shown only while the expected proxy did not answer
    [ObservableProperty]
    public partial StatusMessage? ProxyWarning { get; private set; }

    // null = service not reachable
    internal void Apply(StatusDto? status)
    {
        if (status is null)
        {
            SetUnavailable();
            return;
        }

        EdgePolicyText = StateLabels.Label(status.EdgePolicy);
        ProxyExpected = status.Proxy != ProxyState.NotExpected;
        ProxyText = ProxyExpected ? StateLabels.Label(status.Proxy) : Strings.Browser_ProxyNotExpected;
        ProxyWarning = status.Proxy == ProxyState.Unreachable ? MessageCatalog.For("PROXY_UNAVAILABLE") : null;
    }

    [MemberNotNull(nameof(EdgePolicyText), nameof(ProxyText))]
    private void SetUnavailable()
    {
        EdgePolicyText = Strings.Common_Unavailable;
        ProxyText = Strings.Common_Unavailable;
        ProxyExpected = true;
        ProxyWarning = null;
    }
}
