using Microsoft.Extensions.Time.Testing;
using Ntm.Core.Policy;
using Ntm.Core.Routing;
using Ntm.Service.Audit;
using Ntm.Service.Hosting;
using Ntm.Service.Orchestration;
using Ntm.Service.Probes;
using Ntm.Service.Routing;
using Ntm.Service.Snapshots;
using Ntm.Service.State;
using Ntm.Service.Tests.Builders;
using Ntm.Service.Tests.Fakes;

namespace Ntm.Service.Tests.Harness;

// Scenario harness: the real orchestrator, Core logic (policy loader, planner, executor, state machine) and service building blocks
// wired by hand over the fakes and a FakeTimeProvider (never the composition root). The fakes (policy source, GPO values, inventory,
// route table, journal, probe runner) and the state file live across Restart; everything else is rebuilt, like a new process.
// Tests drive it with Post*/Advance/Restart, each of which returns once the orchestrator is idle again, and read Status, Events and
// Table. DisposeAsync ends the run without a rollback and asserts the route table invariants (no /0, no IPv6, no foreign deletes).
internal sealed class ServiceHarness : IAsyncDisposable
{
    // Before the first apply of any scenario: routes applied at the default fake time survive a restart that is not a reboot.
    public static readonly DateTimeOffset DefaultBootUtc = SnapshotBuilder.DefaultNowUtc.AddDays(-1);

    private static readonly TimeSpan WaitLimit = TimeSpan.FromSeconds(30);

    private readonly string _directory;
    private CancellationTokenSource? _run;
    private long _generation;
    private bool _disposed;

    private readonly DataDirectoryReport _dataDirectories;

    // insecureDirectories: the data directories the composition root would have found untrusted (DataDirectoryReport.State / Logs).
    public ServiceHarness(params string[] insecureDirectories)
    {
        _dataDirectories = insecureDirectories.Length == 0 ? DataDirectoryReport.Secure : new DataDirectoryReport(insecureDirectories);
        Time = new FakeTimeProvider(SnapshotBuilder.DefaultNowUtc);
        Table = new FakeRouteTable(Time);
        Inventory = new FakeNetworkInventory(Time, Table);
        Probes = new FakeProbeRunner(Time);
        Policy = new FakePolicySource();
        Admin = new FakeAdminOverridesSource();
        Edge = new FakeEdgePolicyReader();
        Journal = new InMemoryRouteJournal();
        Sink = new MemoryAuditSink();
        _directory = Path.Combine(Path.GetTempPath(), "ntm-service-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_directory);
        StateFilePath = Path.Combine(_directory, "service-state.json");
        StateFile = new ServiceStateFile(StateFilePath);
        Build(DefaultBootUtc);
    }

    public FakeTimeProvider Time { get; }

    public FakeRouteTable Table { get; }

    public FakeNetworkInventory Inventory { get; }

    public FakeProbeRunner Probes { get; }

    public FakePolicySource Policy { get; }

    public FakeAdminOverridesSource Admin { get; }

    public FakeEdgePolicyReader Edge { get; }

    public InMemoryRouteJournal Journal { get; }

    public MemoryAuditSink Sink { get; }

    public ServiceStateFile StateFile { get; }

    public string StateFilePath { get; }

    // The JSONL writer the orchestrator configures from policy.logging (a fresh one per run, 50 MiB / 30 days until a policy is accepted).
    public string LogDirectory => Path.Combine(_directory, "logs");

    public RotatingJsonlWriter LogWriter { get; private set; } = null!;

    public ServiceOptions Options { get; } = new();

    public TriggerInbox Inbox { get; private set; } = null!;

    public ServiceStatusStore StatusStore { get; private set; } = null!;

    public SnapshotStore Snapshots { get; private set; } = null!;

    public RouteCoordinator Coordinator { get; private set; } = null!;

    public ServiceOrchestrator Orchestrator { get; private set; } = null!;

    public IpcAuditAdapter IpcAudit { get; private set; } = null!;

    public ProbeScheduler ProbeScheduler { get; private set; } = null!;

    public ExpiryScheduler Expiry { get; private set; } = null!;

    public ServiceStatus Status => StatusStore.Current;

    // Audit records of one Windows Event Log id (SPEC 15.1), in write order.
    public IReadOnlyList<AuditRecord> Events(int eventId) => [.. Sink.Records.Where(r => r.EventId == eventId)];

    // A valid ApprovedRoutes policy (revision as given) and the GPO values that allow it.
    public void UseActivePolicy(long revision = 1)
    {
        Policy.Set(PolicyJsonBuilder.Active(Time.GetUtcNow(), revision));
        Admin.AllowApprovedRoutes();
    }

    public void UseVpnDisconnected() => Inventory.Returns(new SnapshotBuilder().VpnDown().Build());

    public void UseVpnConnected() => Inventory.Returns(new SnapshotBuilder().Build());

    // Starts the orchestrator and returns once the Start batch (recovery, first evaluation) is done.
    public async Task StartAsync()
    {
        _run = new CancellationTokenSource();
        await Orchestrator.StartAsync(_run.Token);
        await DrainAsync();
    }

    // Start plus the VPN hysteresis: the second assessment two seconds later makes the VPN state stable.
    public async Task StartStableAsync()
    {
        await StartAsync();
        await AdvanceAsync(Options.VpnConfirmDelay);
    }

    public async Task PostAsync(TriggerKind kind)
    {
        Inbox.Post(kind);
        await DrainAsync();
    }

    public async Task NetworkChangedAsync()
    {
        Inbox.Post(TriggerKind.NetworkChanged, Interlocked.Increment(ref _generation));
        await DrainAsync();
    }

    // A policy poll: the policy source and the GPO values are read again.
    public Task PollAsync() => PostAsync(TriggerKind.PolicyPoll);

    // Moves the fake clock (timers fire inside) and waits until everything they posted is evaluated.
    public async Task AdvanceAsync(TimeSpan delta)
    {
        Time.Advance(delta);
        await DrainAsync();
    }

    // Graceful stop: owned routes are rolled back within the budget.
    public Task StopAsync() => StopRunAsync(graceful: true);

    // A new process over the same journal, state file and route table. Crash (default) just abandons the old one, as a killed process
    // would; graceful runs the Stop rollback first. reboot makes every route applied so far older than the boot time (ActiveStore
    // routes do not survive a reboot; the harness table keeps them, so tests remove them with Table.SimulateExternalRemoval).
    public async Task RestartAsync(bool graceful = false, bool reboot = false)
    {
        await StopRunAsync(graceful);
        DisposeRun();
        if (reboot)
        {
            // The machine was down for a while, then booted a minute ago: everything applied before that instant is gone.
            Time.Advance(TimeSpan.FromMinutes(5));
        }

        Build(reboot ? Time.GetUtcNow() - TimeSpan.FromMinutes(1) : DefaultBootUtc);
        await StartAsync();
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try
        {
            await StopRunAsync(graceful: false);
            DisposeRun();
            Table.AssertInvariants();
        }
        finally
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    private async Task DrainAsync() => await Orchestrator.WhenDrainedAsync().WaitAsync(WaitLimit);

    private async Task StopRunAsync(bool graceful)
    {
        if (_run is null)
        {
            return;
        }

        var run = _run;
        _run = null;
        if (graceful)
        {
            await Orchestrator.StopAsync(CancellationToken.None);
        }
        else
        {
            await run.CancelAsync();
            await (Orchestrator.ExecuteTask ?? Task.CompletedTask).WaitAsync(WaitLimit);
        }

        run.Dispose();
    }

    private void DisposeRun()
    {
        Orchestrator.Dispose();
        Expiry.Dispose();
        ProbeScheduler.Dispose();
        Coordinator.Dispose();
        LogWriter.Dispose();
    }

    private void Build(DateTimeOffset bootUtc)
    {
        var rateLimiter = new AuditRateLimiter();
        var audit = new AuditLog(Time, () =>
        {
            var current = StatusStore.Current;
            return new AuditScope(current.Policy?.PolicyId, current.Policy?.Revision, current.State.ToString());
        }, rateLimiter, [Sink]);

        Inbox = new TriggerInbox();
        StatusStore = new ServiceStatusStore(ServiceStatus.Starting(Time.GetUtcNow()));
        Snapshots = new SnapshotStore();
        var planner = new RoutePlanner();
        Coordinator = new RouteCoordinator(Inventory, Table, Journal, Probes, planner, Time);
        Expiry = new ExpiryScheduler(Inbox, Time);
        var results = new ProbeResultStore();
        ProbeScheduler = new ProbeScheduler(Probes, results, new ManualProbeGate(Time, Options.ManualProbeMinInterval), audit, Time, Options);
        IpcAudit = new IpcAuditAdapter(audit);
        LogWriter = new RotatingJsonlWriter(LogDirectory, Time, 50L * 1024 * 1024, 30, Options.LogQuotaBytes);
        Orchestrator = new ServiceOrchestrator(
            Inbox,
            new PolicyLoader(Policy, StateFile, Time),
            Admin,
            StateFile,
            Inventory,
            Edge,
            planner,
            Coordinator,
            new StartupRecovery(Coordinator, audit, Time, bootUtc),
            Snapshots,
            ProbeScheduler,
            results,
            Expiry,
            StatusStore,
            audit,
            IpcAudit,
            LogWriter,
            _dataDirectories,
            Options,
            Time);
    }
}
