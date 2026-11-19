namespace Ntm.Ui.Infrastructure;

// Periodic refresh that only runs between Start and Stop (the window is visible); no busy polling.
// The first refresh happens one interval after Start: the caller refreshes immediately when it shows the window.
public sealed class RefreshScheduler
{
    private readonly TimeProvider _time;
    private readonly TimeSpan _interval;
    private CancellationTokenSource? _cts;

    public RefreshScheduler(TimeProvider time, TimeSpan interval)
    {
        ArgumentNullException.ThrowIfNull(time);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(interval, TimeSpan.Zero);
        _time = time;
        _interval = interval;
    }

    // Starting while already started restarts the schedule. The callback owns its own error handling.
    public void Start(Func<CancellationToken, Task> refresh)
    {
        ArgumentNullException.ThrowIfNull(refresh);
        Stop();

        var cts = new CancellationTokenSource();
        _cts = cts;
        var timer = new PeriodicTimer(_interval, _time);
        _ = Task.Run(() => LoopAsync(timer, refresh, cts.Token), CancellationToken.None);
    }

    public void Stop()
    {
        var cts = _cts;
        _cts = null;
        if (cts is null)
        {
            return;
        }

        cts.Cancel();
        cts.Dispose();
    }

    private static async Task LoopAsync(PeriodicTimer timer, Func<CancellationToken, Task> refresh, CancellationToken ct)
    {
        using (timer)
        {
            var running = Task.CompletedTask;
            try
            {
                while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
                {
                    if (!running.IsCompleted)
                    {
                        continue; // the previous refresh is still in flight: skip this tick
                    }

                    running = Task.Run(() => refresh(ct), CancellationToken.None);
                }
            }
            catch (OperationCanceledException)
            {
                // Stop() was called
            }
        }
    }
}
