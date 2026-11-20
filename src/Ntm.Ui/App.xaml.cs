using System.Globalization;
using System.Reflection;
using System.Windows;
using System.Windows.Markup;
using Ntm.Ui.Infrastructure;
using Ntm.Ui.Ipc;
using Ntm.Ui.Resources;
using Ntm.Ui.Shell;
using Ntm.Ui.ViewModels;

namespace Ntm.Ui;

public sealed partial class App : Application, IDisposable
{
    private const string TrayArgument = "--tray";

    private SingleInstanceGuard? _guard;
    private TrayIcon? _tray;
    private MainViewModel? _viewModel;
    private MainWindow? _window;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // one UI per logon session: a second launch asks the first to show its window and exits
        _guard = new SingleInstanceGuard();
        if (!_guard.TryAcquire())
        {
            _guard.SignalExisting();
            Shutdown();
            return;
        }

        _guard.ActivationRequested += (_, _) => Dispatcher.BeginInvoke(ShowMainWindow);

        FrameworkElement.LanguageProperty.OverrideMetadata(
            typeof(FrameworkElement),
            new FrameworkPropertyMetadata(XmlLanguage.GetLanguage(CultureInfo.CurrentUICulture.IetfLanguageTag)));

        var version = typeof(App).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
            ?? Strings.Support_VersionUnknown;
        _viewModel = new MainViewModel(
            new NtmPipeClient(),
            new WpfUiDispatcher(Dispatcher),
            TimeProvider.System,
            new WpfReportSaveDialog(() => _window),
            version);
        _tray = new TrayIcon(_viewModel, ShowMainWindow, ExitFromTray);

        // --tray (logon Run entry) stays in the notification area; a manual launch shows the window
        if (!e.Args.Contains(TrayArgument, StringComparer.OrdinalIgnoreCase))
        {
            ShowMainWindow();
        }
    }

    // logoff must not be blocked by a window that only hides on close
    protected override void OnSessionEnding(SessionEndingCancelEventArgs e)
    {
        _window?.AllowClose();
        base.OnSessionEnding(e);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        Dispose();
        base.OnExit(e);
    }

    public void Dispose()
    {
        _tray?.Dispose();
        _guard?.Dispose();
    }

    // the window is created on first use and reused afterwards
    private void ShowMainWindow()
    {
        _window ??= new MainWindow(_viewModel!);
        _window.Show();
        if (_window.WindowState == WindowState.Minimized)
        {
            _window.WindowState = WindowState.Normal;
        }

        _window.Activate();
    }

    // the only way out of the UI; the service is never touched
    private void ExitFromTray()
    {
        _window?.AllowClose();
        Shutdown();
    }
}
