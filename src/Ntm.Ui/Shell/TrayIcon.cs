using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Data;
using CommunityToolkit.Mvvm.Input;
using H.NotifyIcon;
using Ntm.Ui.Resources;
using Ntm.Ui.ViewModels;

namespace Ntm.Ui.Shell;

// Notification-area icon: tooltip from the view model, "Apri" / "Esci". It never calls the service (FR-13, NFR-03).
public sealed class TrayIcon : IDisposable
{
    private readonly TaskbarIcon _icon;

    public TrayIcon(MainViewModel viewModel, Action open, Action exit)
    {
        ArgumentNullException.ThrowIfNull(viewModel);
        ArgumentNullException.ThrowIfNull(open);
        ArgumentNullException.ThrowIfNull(exit);

        var openItem = new MenuItem { Header = Strings.Tray_Open, Command = new RelayCommand(open) };
        AutomationProperties.SetName(openItem, Strings.Tray_Open);
        var exitItem = new MenuItem { Header = Strings.Tray_Exit, Command = new RelayCommand(exit) };
        AutomationProperties.SetName(exitItem, Strings.Tray_Exit);

        _icon = new TaskbarIcon
        {
            // no .ico asset: the icon is drawn from system colours so it follows the contrast themes
            IconSource = new GeneratedIconSource
            {
                Text = "N",
                Foreground = SystemColors.HighlightTextBrush,
                Background = SystemColors.HighlightBrush,
            },
            DoubleClickCommand = new RelayCommand(open),
            ContextMenu = new ContextMenu { Items = { openItem, exitItem } },
        };
        AutomationProperties.SetName(_icon, Strings.Tray_IconAutomationName);
        _icon.SetBinding(TaskbarIcon.ToolTipTextProperty, new Binding(nameof(MainViewModel.TrayToolTip)) { Source = viewModel });

        // create the icon now (there may be no window yet) and without efficiency mode
        _icon.ForceCreate(enablesEfficiencyMode: false);
    }

    public void Dispose() => _icon.Dispose();
}
