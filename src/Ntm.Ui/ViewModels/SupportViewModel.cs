using System.Globalization;
using System.IO;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Ntm.Contracts;
using Ntm.Contracts.Dto;
using Ntm.Ui.Infrastructure;
using Ntm.Ui.Ipc;
using Ntm.Ui.Presentation;
using Ntm.Ui.Resources;

namespace Ntm.Ui.ViewModels;

// Supporto tab: versions, help-desk reference and the sanitized report export (FR-13).
public sealed partial class SupportViewModel : ObservableObject
{
    private static readonly CompositeFormat FileNameFormat = CompositeFormat.Parse(Strings.Support_ExportFileNameFormat);

    private readonly INtmServiceClient _client;
    private readonly IReportSaveDialog _saveDialog;
    private readonly TimeProvider _time;

    public SupportViewModel(INtmServiceClient client, IReportSaveDialog saveDialog, TimeProvider time, string uiVersion)
    {
        _client = client;
        _saveDialog = saveDialog;
        _time = time;
        UiVersion = uiVersion;
        ServiceVersionText = Strings.Support_VersionUnknown;
    }

    public string UiVersion { get; }

    public string ProtocolVersionText { get; } = IpcProtocol.Version.ToString(CultureInfo.InvariantCulture);

    public string HelpDeskText { get; } = Strings.Support_HelpDeskText;

    [ObservableProperty]
    public partial string ServiceVersionText { get; private set; }

    [ObservableProperty]
    public partial StatusMessage? ExportResult { get; private set; }

    // null = service not reachable: the last known version is never shown as current
    internal void Apply(StatusDto? status) =>
        ServiceVersionText = string.IsNullOrWhiteSpace(status?.AgentVersion) ? Strings.Support_VersionUnknown : status.AgentVersion;

    [RelayCommand]
    private async Task ExportAsync(CancellationToken cancellationToken)
    {
        string? path = _saveDialog.PickPath(string.Format(CultureInfo.InvariantCulture, FileNameFormat, _time.GetLocalNow()));
        if (path is null)
        {
            return;
        }

        try
        {
            DiagnosticReportDto report = await _client.ExportDiagnosticReportAsync(cancellationToken);
            await ReportFileWriter.WriteAsync(path, new UTF8Encoding(false).GetString(IpcJson.SerializeReport(report)), cancellationToken);
            ExportResult = MessageCatalog.For("EXPORT_DONE");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // only the exception category is shown, never its text
            ExportResult = MessageCatalog.For("EXPORT_FAILED", ex.GetType().Name);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            ExportResult = ServiceErrorMapper.Map(ex);
        }
    }
}
