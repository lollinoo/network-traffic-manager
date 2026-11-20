using System.Windows;
using Microsoft.Win32;
using Ntm.Ui.Resources;

namespace Ntm.Ui.Infrastructure;

public sealed class WpfReportSaveDialog : IReportSaveDialog
{
    private readonly Func<Window?> _ownerProvider;

    // ownerProvider returns the main window (or null); it is used as owner only while visible.
    public WpfReportSaveDialog(Func<Window?> ownerProvider)
    {
        ArgumentNullException.ThrowIfNull(ownerProvider);
        _ownerProvider = ownerProvider;
    }

    public string? PickPath(string suggestedFileName)
    {
        var dialog = new SaveFileDialog
        {
            Title = Strings.Support_ExportDialogTitle,
            Filter = Strings.Support_ExportFilter,
            DefaultExt = ".json",
            AddExtension = true,
            FileName = suggestedFileName,
            OverwritePrompt = true,
            RestoreDirectory = true,
        };

        var owner = _ownerProvider();
        var accepted = owner is { IsVisible: true } ? dialog.ShowDialog(owner) : dialog.ShowDialog();
        return accepted == true ? dialog.FileName : null;
    }
}
