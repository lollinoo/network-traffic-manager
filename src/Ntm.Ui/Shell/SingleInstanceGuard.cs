namespace Ntm.Ui.Shell;

// One UI per logon session (Local\ namespace): a second launch signals the first one to show its window and exits.
public sealed class SingleInstanceGuard : IDisposable
{
    internal const string MutexName = @"Local\CompanyX.NetworkTrafficManager.Ui";
    internal const string ActivateEventName = @"Local\CompanyX.NetworkTrafficManager.Ui.Activate";

    private readonly Mutex _mutex;
    private readonly EventWaitHandle _activate;
    private RegisteredWaitHandle? _registration;
    private bool _owner;

    public SingleInstanceGuard()
        : this(MutexName, ActivateEventName)
    {
    }

    internal SingleInstanceGuard(string mutexName, string activateEventName)
    {
        _mutex = new Mutex(initiallyOwned: false, mutexName);
        _activate = new EventWaitHandle(false, EventResetMode.AutoReset, activateEventName);
    }

    // Raised on a thread-pool thread when another launch asks this instance to show its window.
    public event EventHandler? ActivationRequested;

    // true = this process is the session's only UI; the mutex is held until Dispose.
    public bool TryAcquire()
    {
        if (_owner)
        {
            return true;
        }

        try
        {
            _owner = _mutex.WaitOne(0);
        }
        catch (AbandonedMutexException)
        {
            // the previous UI died without releasing: we own it now
            _owner = true;
        }

        if (_owner)
        {
            _registration = ThreadPool.RegisterWaitForSingleObject(_activate, OnActivate, null, Timeout.Infinite, executeOnlyOnce: false);
        }

        return _owner;
    }

    // Asks the running instance to show its window (called by the second launch).
    public void SignalExisting() => _activate.Set();

    public void Dispose()
    {
        _registration?.Unregister(null);
        if (_owner)
        {
            _mutex.ReleaseMutex();
            _owner = false;
        }

        _mutex.Dispose();
        _activate.Dispose();
    }

    private void OnActivate(object? state, bool timedOut) => ActivationRequested?.Invoke(this, EventArgs.Empty);
}
