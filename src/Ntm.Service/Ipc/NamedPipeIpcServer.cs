using System.ComponentModel;
using System.Diagnostics.CodeAnalysis;
using System.IO.Pipes;
using System.Security.Principal;
using Microsoft.Extensions.Hosting;
using Microsoft.Win32.SafeHandles;
using Ntm.Contracts;

namespace Ntm.Service.Ipc;

// Secured local named-pipe server (FR-11, T14, T15). Every instance comes from PipeInstanceFactory; one listener is always
// waiting and this process holds at least one instance of the name for its whole lifetime (a replacement exists before the
// instance it replaces is released), so a local user can never find the name free; each connection carries one request frame,
// answered under 5 s deadlines. No exception escapes ExecuteAsync except on stop, and no exception text ever reaches the wire.
public sealed class NamedPipeIpcServer : BackgroundService
{
    private const int ErrorAccessDenied = 5;

    // first instance only (nothing holds the name yet)
    private static readonly TimeSpan InitialBackoff = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan MaxBackoff = TimeSpan.FromSeconds(60);

    // replacement instances: short, because the pipe's instance cap frees up as soon as a session ends
    private static readonly TimeSpan ReplacementRetry = TimeSpan.FromMilliseconds(100);

    private readonly IIpcAuditSink _audit;
    private readonly PipeServerOptions _options;
    private readonly TimeProvider _time;
    private readonly IpcRateLimiter _limiter;
    private readonly IpcDispatcher _dispatcher;
    private readonly Lock _sync = new();
    private readonly List<Task> _sessions = [];
    private readonly TaskCompletionSource _firstInstanceSettled = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Func<CreatePipeArgs, SafePipeHandle>? _nativeCreate;
    private int _active;

    public NamedPipeIpcServer(IIpcRequestHandler handler, IIpcAuditSink audit, PipeServerOptions options, TimeProvider timeProvider)
        : this(handler, audit, options, timeProvider, null)
    {
    }

    // nativeCreate is the test seam of PipeInstanceFactory (null = real CreateNamedPipeW).
    internal NamedPipeIpcServer(IIpcRequestHandler handler, IIpcAuditSink audit, PipeServerOptions options, TimeProvider timeProvider,
        Func<CreatePipeArgs, SafePipeHandle>? nativeCreate)
    {
        ArgumentNullException.ThrowIfNull(handler);
        ArgumentNullException.ThrowIfNull(audit);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(timeProvider);

        _audit = audit;
        _options = options;
        _time = timeProvider;
        _nativeCreate = nativeCreate;
        _limiter = new IpcRateLimiter(timeProvider, new IpcRateLimits(), options.MaxSessionsPerSid);
        _dispatcher = new IpcDispatcher(handler, _limiter, audit);
    }

    // Completes once the first pipe instance exists or its creation was refused (squatted); tests await it, because
    // BackgroundService may run ExecuteAsync off the calling thread.
    internal Task FirstInstanceSettled => _firstInstanceSettled.Task;

    [SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "ExecuteAsync must never fault except on stop; the failure is audited.")]
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await ListenAsync(stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // stopping
        }
        catch (Exception)
        {
            Record(IpcAuditKind.ListenerFault);
        }
        finally
        {
            _ = _firstInstanceSettled.TrySetResult();

            // sessions are bound to the stop token and to their deadlines, so this is bounded
            Task[] pending;
            lock (_sync)
            {
                pending = [.. _sessions];
            }

            await Task.WhenAll(pending).ConfigureAwait(false);
        }
    }

    private async Task ListenAsync(CancellationToken ct)
    {
        using var self = WindowsIdentity.GetCurrent();
        var serverSid = self.User ?? throw new InvalidOperationException("The server process has no user SID.");
        var factory = new PipeInstanceFactory(_options.PipeName, PipeSecurityFactory.Create(serverSid), _options.MaxConcurrentSessions + 2, _nativeCreate);

        var listener = await CreateAsync(factory, first: true, ct).ConfigureAwait(false);
        _ = _firstInstanceSettled.TrySetResult();
        if (listener is null)
        {
            return;
        }

        try
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await listener.WaitForConnectionAsync(ct).ConfigureAwait(false);
                }
                catch (IOException)
                {
                    // the client vanished between connect and accept: the spent instance keeps the name until its replacement exists
                    var spent = listener;
                    listener = await CreateAsync(factory, first: false, ct).ConfigureAwait(false);
                    await spent.DisposeAsync().ConfigureAwait(false);
                    if (listener is null)
                    {
                        return;
                    }

                    continue;
                }

                // The connected pipe is served at once but kept open until its replacement exists: when the instance cap blocks the
                // replacement it is the last instance of the name this process holds, and releasing it would leave the name free.
                var connected = listener;
                listener = null;
                var replaced = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                StartSession(connected, replaced.Task, ct);
                try
                {
                    listener = await CreateAsync(factory, first: false, ct).ConfigureAwait(false);
                }
                finally
                {
                    _ = replaced.TrySetResult();
                }

                if (listener is null)
                {
                    return;
                }
            }
        }
        finally
        {
            if (listener is not null)
            {
                await listener.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    // Creates one instance. Null = the name is held by a foreign owner on ANY create, not only the first (audited): fail closed,
    // never join a foreign pipe and never create without the first-instance flag. Other failures (the instance cap, a transient
    // error) are audited once and retried: the first instance with backoff, a replacement quickly while the caller's instance keeps the name.
    private async Task<NamedPipeServerStream?> CreateAsync(PipeInstanceFactory factory, bool first, CancellationToken ct)
    {
        var delay = first ? InitialBackoff : ReplacementRetry;
        var faulted = false;
        while (true)
        {
            try
            {
                return factory.Create(first);
            }
            catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorAccessDenied)
            {
                Record(IpcAuditKind.ListenerSquatted);
                return null;
            }
            catch (Win32Exception)
            {
                if (!faulted)
                {
                    faulted = true;
                    Record(IpcAuditKind.ListenerFault);
                }
            }

            await Task.Delay(delay, _time, ct).ConfigureAwait(false);
            if (first)
            {
                delay = TimeSpan.FromTicks(Math.Min(delay.Ticks * 2, MaxBackoff.Ticks));
            }
        }
    }

    // keepOpenUntil: the pipe is not released before this completes (see ListenAsync)
    private void StartSession(NamedPipeServerStream pipe, Task keepOpenUntil, CancellationToken stop)
    {
        // counted here, before the task runs, so the cap cannot be overshot by a burst of connections
        var busy = Interlocked.Increment(ref _active) > _options.MaxConcurrentSessions;
        var session = Task.Run(() => RunSessionAsync(pipe, busy, keepOpenUntil, stop), CancellationToken.None);
        lock (_sync)
        {
            _sessions.RemoveAll(t => t.IsCompleted);
            _sessions.Add(session);
        }
    }

    [SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "A session fault must close that connection only and be audited.")]
    private async Task RunSessionAsync(NamedPipeServerStream pipe, bool busy, Task keepOpenUntil, CancellationToken stop)
    {
        try
        {
            await using (pipe.ConfigureAwait(false))
            {
                try
                {
                    await ServeAsync(pipe, busy, stop).ConfigureAwait(false);
                }
                finally
                {
                    await keepOpenUntil.ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // deadline or stop: the pipe is closed without further bytes
        }
        catch (IOException)
        {
            // the client disconnected
        }
        catch (Exception)
        {
            Record(IpcAuditKind.ListenerFault);
        }
        finally
        {
            _ = Interlocked.Decrement(ref _active);
        }
    }

    private async Task ServeAsync(NamedPipeServerStream pipe, bool busy, CancellationToken stop)
    {
        if (busy)
        {
            Record(IpcAuditKind.RateLimited, IpcErrorCode.Busy);
            await RejectAsync(pipe, IpcErrorCode.Busy, stop).ConfigureAwait(false);
            return;
        }

        byte[]? request;
        try
        {
            using var deadline = new Deadline(_options.IoTimeout, _time, stop);
            request = await IpcFrameCodec.ReadFrameAsync(pipe, IpcProtocol.MaxRequestBytes, deadline.Token).ConfigureAwait(false);
        }
        catch (IpcFrameException ex)
        {
            if (ex.Error == IpcFrameError.TooLarge)
            {
                // answered from the header alone: the body is never read
                Record(IpcAuditKind.BadRequest, IpcErrorCode.RequestTooLarge);
                await RejectAsync(pipe, IpcErrorCode.RequestTooLarge, stop).ConfigureAwait(false);
            }
            else
            {
                Record(IpcAuditKind.BadRequest, IpcErrorCode.BadRequest);
            }

            return;
        }

        // clean EOF before any byte: nothing to answer
        if (request is null)
        {
            return;
        }

        // The token can only be read after the client has written to the pipe (ImpersonateNamedPipeClient needs a completed read), so
        // the per-SID cap below applies as soon as the caller is identifiable. Until then a connection holds one of the global
        // MaxConcurrentSessions slots for at most one IoTimeout (the read above runs under that deadline).
        if (CallerIdentityReader.Read(pipe, _options.PolicyAdminSids) is not { } caller)
        {
            Record(IpcAuditKind.AccessDenied, IpcErrorCode.AccessDenied);
            await RejectAsync(pipe, IpcErrorCode.AccessDenied, stop).ConfigureAwait(false);
            return;
        }

        if (!_limiter.TryEnterSession(caller.UserSid))
        {
            _audit.Record(new IpcAuditEvent(IpcAuditKind.RateLimited, IpcErrorCode.Busy, null, caller.UserSid, caller.SessionId, caller.ClientProcessIdForAudit));
            await RejectAsync(pipe, IpcErrorCode.Busy, stop).ConfigureAwait(false);
            return;
        }

        try
        {
            byte[] response;
            using (var deadline = new Deadline(_options.IoTimeout, _time, stop))
            {
                response = await _dispatcher.DispatchAsync(request, caller, deadline.Token).ConfigureAwait(false);
            }

            using (var deadline = new Deadline(_options.IoTimeout, _time, stop))
            {
                await IpcFrameCodec.WriteFrameAsync(pipe, response, IpcProtocol.MaxResponseBytes, deadline.Token).ConfigureAwait(false);
            }

            await AwaitClientCloseAsync(pipe, stop).ConfigureAwait(false);
        }
        finally
        {
            _limiter.ExitSession(caller.UserSid);
        }
    }

    private async Task RejectAsync(NamedPipeServerStream pipe, IpcErrorCode code, CancellationToken stop)
    {
        var payload = IpcJson.SerializeResponse(new IpcResponse<NoData>
        {
            Version = IpcProtocol.Version,
            Ok = false,
            Error = new IpcError { Code = code },
        });
        using (var deadline = new Deadline(_options.IoTimeout, _time, stop))
        {
            await IpcFrameCodec.WriteFrameAsync(pipe, payload, IpcProtocol.MaxResponseBytes, deadline.Token).ConfigureAwait(false);
        }

        await AwaitClientCloseAsync(pipe, stop).ConfigureAwait(false);
    }

    // DisconnectNamedPipe would discard the unread response and WaitForPipeDrain cannot be cancelled, so the server
    // waits (under the deadline) for the client to close its end.
    private async Task AwaitClientCloseAsync(NamedPipeServerStream pipe, CancellationToken stop)
    {
        using var deadline = new Deadline(_options.IoTimeout, _time, stop);
        var buffer = new byte[256];
        while (await pipe.ReadAsync(buffer, deadline.Token).ConfigureAwait(false) > 0)
        {
        }
    }

    private void Record(IpcAuditKind kind, IpcErrorCode? code = null) =>
        _audit.Record(new IpcAuditEvent(kind, code, null, null, null, null));

    // IoTimeout from the injected clock, linked to the stop token.
    private sealed class Deadline : IDisposable
    {
        private readonly CancellationTokenSource _timeout;
        private readonly CancellationTokenSource _linked;

        public Deadline(TimeSpan timeout, TimeProvider time, CancellationToken stop)
        {
            _timeout = new CancellationTokenSource(timeout, time);
            _linked = CancellationTokenSource.CreateLinkedTokenSource(stop, _timeout.Token);
        }

        public CancellationToken Token => _linked.Token;

        public void Dispose()
        {
            _linked.Dispose();
            _timeout.Dispose();
        }
    }
}
