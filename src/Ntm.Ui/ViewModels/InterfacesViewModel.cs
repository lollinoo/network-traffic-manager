using System.Collections.ObjectModel;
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

// Interfacce tab: the last network snapshot summary. Values are shown exactly as the service sanitized them (T23).
public sealed partial class InterfacesViewModel : ObservableObject
{
    private static readonly CompositeFormat CapturedAtFormat = CompositeFormat.Parse(Strings.Interfaces_CapturedAtFormat);

    private readonly INtmServiceClient _client;
    private readonly IUiDispatcher _ui;
    private int _loading;

    public InterfacesViewModel(INtmServiceClient client, IUiDispatcher ui)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(ui);
        _client = client;
        _ui = ui;
    }

    public ObservableCollection<InterfaceRow> Items { get; } = [];

    [ObservableProperty]
    public partial string? CapturedAtText { get; private set; }

    [ObservableProperty]
    public partial StatusMessage? Error { get; private set; }

    // whether the last load got a snapshot from the service. The load sets it itself, never through the dispatcher: a caller
    // that awaits LoadCommand cannot read Error for this, because Apply/ApplyError may not have run yet when the load returns
    internal bool LastLoadSucceeded { get; private set; }

    // success replaces the rows and clears the error
    internal void Apply(SnapshotSummaryDto snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        Items.Clear();
        foreach (InterfaceSummaryDto summary in snapshot.Interfaces)
        {
            Items.Add(new InterfaceRow(
                summary.DisplayName,
                StateLabels.Label(summary.Kind),
                summary.IsUp ? Strings.Interfaces_StatusUp : Strings.Interfaces_StatusDown,
                string.Join(", ", summary.Addresses),
                string.Join(", ", summary.Gateways)));
        }

        string time = snapshot.CapturedUtc.ToLocalTime().ToString(Strings.Common_TimeFormat, CultureInfo.InvariantCulture);
        CapturedAtText = string.Format(CultureInfo.InvariantCulture, CapturedAtFormat, time);
        Error = null;
    }

    // failure: stale rows would read as current, so they are cleared
    internal void ApplyError(Exception exception)
    {
        Items.Clear();
        CapturedAtText = null;
        Error = ServiceErrorMapper.Map(exception);
    }

    // a second Load while one is in flight is ignored; the command is not cancelable, so a re-entrant ExecuteAsync cannot cancel the first call
    [RelayCommand]
    private async Task LoadAsync()
    {
        if (Interlocked.Exchange(ref _loading, 1) == 1)
        {
            return;
        }

        try
        {
            SnapshotSummaryDto snapshot = await _client.GetSnapshotSummaryAsync(CancellationToken.None);
            LastLoadSucceeded = true;
            _ui.Post(() => Apply(snapshot));
        }
        catch (Exception ex)
        {
            LastLoadSucceeded = false;
            _ui.Post(() => ApplyError(ex));
        }
        finally
        {
            Volatile.Write(ref _loading, 0);
        }
    }
}
