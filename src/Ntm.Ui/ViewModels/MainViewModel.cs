using System.Globalization;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Ntm.Contracts.Dto;
using Ntm.Ui.Infrastructure;
using Ntm.Ui.Ipc;
using Ntm.Ui.Presentation;
using Ntm.Ui.Resources;

namespace Ntm.Ui.ViewModels;

public enum MainTab
{
    Dashboard,
    Interfaces,
    Diagnostics,
    Policy,
    Browser,
    Support,
}

// Main window: header (VPN, Rete X, Servizio, Policy), tabs, footer commands and the 30 s refresh that runs only while
// the window is visible (FR-13, NFR-01, NFR-03). The UI never changes policy or routes: there is no policy-reload operation here.
public sealed partial class MainViewModel : ObservableObject
{
    internal static readonly TimeSpan RefreshInterval = TimeSpan.FromSeconds(30);

    private static readonly CompositeFormat PolicyFormat = CompositeFormat.Parse(Strings.Header_PolicyFormat);
    private static readonly CompositeFormat ToolTipFormat = CompositeFormat.Parse(Strings.Tray_ToolTipFormat);

    private readonly INtmServiceClient _client;
    private readonly IUiDispatcher _ui;
    private readonly TimeProvider _time;
    private readonly RefreshScheduler _scheduler;
    private int _refreshing;
    private bool _interfacesLoaded;
    private bool _diagnosticsLoaded;

    public MainViewModel(INtmServiceClient client, IUiDispatcher ui, TimeProvider time, IReportSaveDialog saveDialog, string uiVersion)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(ui);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(saveDialog);
        ArgumentNullException.ThrowIfNull(uiVersion);
        _client = client;
        _ui = ui;
        _time = time;
        _scheduler = new RefreshScheduler(time, RefreshInterval);

        Dashboard = new DashboardViewModel();
        Interfaces = new InterfacesViewModel(client, ui);
        Diagnostics = new DiagnosticsViewModel(client, ui, time);
        Policy = new PolicyViewModel(time);
        Browser = new BrowserViewModel();
        Support = new SupportViewModel(client, saveDialog, time, uiVersion);

        // the diagnostics run polls the status: the header follows it, and the last poll is the refresh after the run
        Diagnostics.StatusPolled += (_, status) => _ui.Post(() => ApplyStatus(status));

        VpnText = Strings.Main_Loading;
        NetworkXText = Strings.Main_Loading;
        ServiceText = Strings.Main_Loading;
        PolicyText = Strings.Main_Loading;
        TrayToolTip = ToolTip(Strings.Main_Loading);
    }

    public DashboardViewModel Dashboard { get; }

    public InterfacesViewModel Interfaces { get; }

    public DiagnosticsViewModel Diagnostics { get; }

    public PolicyViewModel Policy { get; }

    public BrowserViewModel Browser { get; }

    public SupportViewModel Support { get; }

    [ObservableProperty]
    public partial string VpnText { get; private set; }

    [ObservableProperty]
    public partial string NetworkXText { get; private set; }

    [ObservableProperty]
    public partial string ServiceText { get; private set; }

    [ObservableProperty]
    public partial string PolicyText { get; private set; }

    // footer status line (LiveSetting=Polite); null when the last refresh succeeded
    [ObservableProperty]
    public partial StatusMessage? Message { get; private set; }

    // false = the service did not answer: the header shows "Non disponibile"
    [ObservableProperty]
    public partial bool IsConnected { get; private set; }

    [ObservableProperty]
    public partial DateTimeOffset? LastUpdated { get; private set; }

    [ObservableProperty]
    public partial string TrayToolTip { get; private set; }

    // selecting Interfacce or Diagnostica loads it once (again only after a failed load); it is never polled
    [ObservableProperty]
    public partial MainTab SelectedTab { get; set; }

    public IAsyncRelayCommand RunDiagnosticsCommand => Diagnostics.RunCommand;

    public IAsyncRelayCommand ExportReportCommand => Support.ExportCommand;

    // immediate refresh, then every RefreshInterval until the window is hidden
    public void OnWindowShown()
    {
        _ = RefreshCommand.ExecuteAsync(null);
        _scheduler.Start(_ => RefreshAsync());
    }

    // zero IPC while in the tray
    public void OnWindowHidden() => _scheduler.Stop();

    partial void OnSelectedTabChanged(MainTab value) => LoadSelectedTab();

    // the flag is set while the load runs (no second load) and kept only if it succeeded: a failed load, for example
    // because the service is not up yet, is retried on the next selection of the tab or the next successful refresh
    private void LoadSelectedTab()
    {
        if (SelectedTab == MainTab.Interfaces && !_interfacesLoaded)
        {
            _ = LoadInterfacesAsync();
        }
        else if (SelectedTab == MainTab.Diagnostics && !_diagnosticsLoaded)
        {
            _ = LoadDiagnosticsAsync();
        }
    }

    private async Task LoadInterfacesAsync()
    {
        _interfacesLoaded = true;
        await Interfaces.LoadCommand.ExecuteAsync(null);
        _interfacesLoaded = Interfaces.LastLoadSucceeded;
    }

    private async Task LoadDiagnosticsAsync()
    {
        _diagnosticsLoaded = true;
        await Diagnostics.LoadCommand.ExecuteAsync(null);
        _diagnosticsLoaded = Diagnostics.LastLoadSucceeded;
    }

    // F5 and the periodic tick: a refresh while another one is in flight is ignored
    [RelayCommand]
    private async Task RefreshAsync()
    {
        if (Interlocked.Exchange(ref _refreshing, 1) == 1)
        {
            return;
        }

        try
        {
            StatusDto status = await _client.GetStatusAsync(CancellationToken.None);
            _ui.Post(() =>
            {
                ApplyStatus(status);
                LoadSelectedTab();
            });
        }
        catch (Exception ex)
        {
            StatusMessage message = ServiceErrorMapper.Map(ex);
            _ui.Post(() => ApplyUnavailable(message));
        }
        finally
        {
            Volatile.Write(ref _refreshing, 0);
        }
    }

    private void ApplyStatus(StatusDto status)
    {
        VpnText = StateLabels.Vpn(status.VpnState, status.VpnConfidence ?? Confidence.Low);
        NetworkXText = StateLabels.Label(status.CorporateNetwork);
        ServiceText = StateLabels.Label(status.ServiceState);
        PolicyText = status.PolicyRevision is { } revision
            ? string.Format(CultureInfo.CurrentCulture, PolicyFormat, StateLabels.Label(status.Mode), revision)
            : Strings.Header_PolicyMissing;
        TrayToolTip = ToolTip(ServiceText);
        IsConnected = true;
        LastUpdated = _time.GetUtcNow();
        Message = null;
        ApplyToScreens(status);
    }

    // nothing from the previous status stays on screen as if it were current
    private void ApplyUnavailable(StatusMessage message)
    {
        VpnText = Strings.Common_Unavailable;
        NetworkXText = Strings.Common_Unavailable;
        ServiceText = Strings.Common_Unavailable;
        PolicyText = Strings.Common_Unavailable;
        TrayToolTip = ToolTip(Strings.Common_Unavailable);
        IsConnected = false;
        Message = message;
        ApplyToScreens(null);
    }

    private void ApplyToScreens(StatusDto? status)
    {
        Dashboard.Apply(status);
        Diagnostics.Apply(status);
        Policy.Apply(status);
        Browser.Apply(status);
        Support.Apply(status);
    }

    private static string ToolTip(string serviceState) => string.Format(CultureInfo.CurrentCulture, ToolTipFormat, serviceState);
}
