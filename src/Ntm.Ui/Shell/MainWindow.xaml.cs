using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using Ntm.Ui.ViewModels;

namespace Ntm.Ui.Shell;

// The window is created once and reused: closing it only hides it, the tray "Esci" is the only way out (FR-13).
public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;
    private bool _exiting;

    public MainWindow(MainViewModel viewModel)
    {
        ArgumentNullException.ThrowIfNull(viewModel);
        _viewModel = viewModel;
        DataContext = viewModel;
        InitializeComponent();
        IsVisibleChanged += OnIsVisibleChanged;
    }

    // Lets the next Close actually close the window (tray "Esci", session end).
    public void AllowClose() => _exiting = true;

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_exiting)
        {
            e.Cancel = true;
            Hide();
        }

        base.OnClosing(e);
    }

    // zero IPC while hidden: refreshing starts on show and stops on hide
    private void OnIsVisibleChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (IsVisible)
        {
            _viewModel.OnWindowShown();
        }
        else
        {
            _viewModel.OnWindowHidden();
        }
    }

    // tab order of the XAML matches MainTab; inner list selections bubble here and are ignored
    private void OnTabSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (ReferenceEquals(e.OriginalSource, Tabs) && Tabs.SelectedIndex >= 0)
        {
            _viewModel.SelectedTab = (MainTab)Tabs.SelectedIndex;
        }
    }
}
