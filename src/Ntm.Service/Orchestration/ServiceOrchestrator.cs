using System.Collections.Concurrent;
using System.Globalization;
using Microsoft.Extensions.Hosting;
using Ntm.Core.Browser;
using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Identity;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.Ports;
using Ntm.Core.Routing;
using Ntm.Core.State;
using Ntm.Core.Vpn;
using Ntm.Service.Audit;
using Ntm.Service.Hosting;
using Ntm.Service.Probes;
using Ntm.Service.Routing;
using Ntm.Service.Snapshots;
using Ntm.Service.State;

namespace Ntm.Service.Orchestration;

// The single reader of the TriggerInbox (ARCHITECTURE 5.5): every batch runs policy, snapshot, VPN hysteresis, reconcile, plan,
// decide, act and publish in this one loop, so route writes and state transitions are serialised without further locking.
// Startup (journal recovery) and Stop (rollback within the budget) are the first and last batch of the same loop.
internal sealed class ServiceOrchestrator : BackgroundService
{
    // Test seam: a batch carrying only this bit evaluates nothing and completes the barriers requested through WhenDrainedAsync.
    internal const TriggerKind BarrierKind = (TriggerKind)(1 << 30);

    private const string DefaultVendorService = "PulseSecureService";
    private const int RemovalsBeforeLatch = 2;
    private const int VendorRouteChangeEvent = 304;
    private const long BytesPerMiB = 1024 * 1024;
    private const TriggerKind PolicyTriggers = TriggerKind.Start | TriggerKind.PolicyReload | TriggerKind.PolicyPoll | TriggerKind.Expiry;
    private const TriggerKind SnapshotTriggers = TriggerKind.Start | TriggerKind.NetworkChanged | TriggerKind.Resumed | TriggerKind.VpnConfirm;

    // SPEC 4.1: a VPN session that ends right after an apply is read as enforcement, not as an unrelated disconnect.
    private static readonly TimeSpan SessionTerminationWindow = TimeSpan.FromSeconds(60);

    private readonly TriggerInbox _inbox;
    private readonly IPolicyProvider _policies;
    private readonly IAdminOverridesSource _adminSource;
    private readonly ServiceStateFile _stateFile;
    private readonly INetworkInventory _inventory;
    private readonly IEdgePolicyReader _edgeReader;
    private readonly IRoutePlanner _planner;
    private readonly RouteCoordinator _routes;
    private readonly StartupRecovery _startup;
    private readonly SnapshotStore _snapshots;
    private readonly ProbeScheduler _probes;
    private readonly ProbeResultStore _probeResults;
    private readonly ExpiryScheduler _expiry;
    private readonly ServiceStatusStore _statusStore;
    private readonly IAuditLog _audit;
    private readonly IpcAuditAdapter _ipcAudit;
    private readonly RotatingJsonlWriter _logs;
    private readonly DataDirectoryReport _data;
    private readonly ServiceOptions _options;
    private readonly TimeProvider _time;
    private readonly ServiceStateMachine _machine;
    private readonly ITimer _confirmTimer;
    private readonly ConcurrentQueue<TaskCompletionSource> _barriers = new();

    private VpnStateTracker _tracker;
    private long _sessionBase;
    private PolicyValidationResult? _result;
    private ValidatedPolicy? _lastValid;
    private string? _policyKey;
    private string? _expiredKey;
    private string? _planKey;
    private string? _netKey;
    private VpnState _lastRawState = VpnState.Unknown;
    private AdminOverrides _admin = AdminOverrides.Default;
    private NetworkSnapshot? _snapshot;
    private VpnAssessment? _raw;
    private VpnState _stableBefore = VpnState.Unknown;
    private VpnObservation? _observation;
    private NetworkIdentityResult? _identity;
    private EdgePolicyReport? _edge;
    private Decision? _decision;
    private PolicyReloadOutcome _reloadOutcome = new(false, null, null, NtmStatusCode.PolicyInvalid);
    private NtmStatusCode _applyCode = NtmStatusCode.Ok;
    private long _networkGeneration;
    private int _externalRemovals;
    private bool _degraded;
    private bool _recheckDegraded;
    private string _correlation = Correlation.New();

    public ServiceOrchestrator(
        TriggerInbox inbox,
        IPolicyProvider policies,
        IAdminOverridesSource adminSource,
        ServiceStateFile stateFile,
        INetworkInventory inventory,
        IEdgePolicyReader edgeReader,
        IRoutePlanner planner,
        RouteCoordinator routes,
        StartupRecovery startup,
        SnapshotStore snapshots,
        ProbeScheduler probes,
        ProbeResultStore probeResults,
        ExpiryScheduler expiry,
        ServiceStatusStore statusStore,
        IAuditLog audit,
        IpcAuditAdapter ipcAudit,
        RotatingJsonlWriter logs,
        DataDirectoryReport data,
        ServiceOptions options,
        TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(inbox);
        ArgumentNullException.ThrowIfNull(policies);
        ArgumentNullException.ThrowIfNull(adminSource);
        ArgumentNullException.ThrowIfNull(stateFile);
        ArgumentNullException.ThrowIfNull(inventory);
        ArgumentNullException.ThrowIfNull(edgeReader);
        ArgumentNullException.ThrowIfNull(planner);
        ArgumentNullException.ThrowIfNull(routes);
        ArgumentNullException.ThrowIfNull(startup);
        ArgumentNullException.ThrowIfNull(snapshots);
        ArgumentNullException.ThrowIfNull(probes);
        ArgumentNullException.ThrowIfNull(probeResults);
        ArgumentNullException.ThrowIfNull(expiry);
        ArgumentNullException.ThrowIfNull(statusStore);
        ArgumentNullException.ThrowIfNull(audit);
        ArgumentNullException.ThrowIfNull(ipcAudit);
        ArgumentNullException.ThrowIfNull(logs);
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(time);
        _inbox = inbox;
        _policies = policies;
        _adminSource = adminSource;
        _stateFile = stateFile;
        _inventory = inventory;
        _edgeReader = edgeReader;
        _planner = planner;
        _routes = routes;
        _startup = startup;
        _snapshots = snapshots;
        _probes = probes;
        _probeResults = probeResults;
        _expiry = expiry;
        _statusStore = statusStore;
        _audit = audit;
        _ipcAudit = ipcAudit;
        _logs = logs;
        _data = data;
        _options = options;
        _time = time;
        _machine = new ServiceStateMachine(time);
        _tracker = new VpnStateTracker(time, options.VpnConfirmDelay);
        _confirmTimer = time.CreateTimer(_ => inbox.Post(TriggerKind.VpnConfirm), null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        _probeResults.RunCompleted += OnProbeRunCompleted;
    }

    private bool Degraded => _degraded || _ipcAudit.ListenerSquatted;

    // Completes once every trigger posted before this call has been evaluated. Tests only.
    internal Task WhenDrainedAsync()
    {
        var barrier = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _barriers.Enqueue(barrier);
        _inbox.Post(BarrierKind);
        return barrier.Task;
    }

    // Stop: owned routes are rolled back within StopRollbackBudget (the journal keeps what did not finish for the next start).
    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
        _correlation = Correlation.New();
        using var budget = new CancellationTokenSource(_options.StopRollbackBudget, _time);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(budget.Token, cancellationToken);
        try
        {
            if (_routes.Ledger.Owned.Count > 0)
            {
                _ = await RollbackAsync(null, "Stop", linked.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            Emit(AuditEventId.RollbackIncomplete, AuditSeverity.Error, "ROLLBACK_INCOMPLETE", "ROLLBACK_INCOMPLETE", ("reason", "StopBudget"));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Fault(ex);
        }

        _ = TryFire(ServiceTrigger.StopRequested);
        Emit(AuditEventId.ServiceLifecycle, AuditSeverity.Information, "SERVICE_STOPPED", null);
        Publish();
    }

    public override void Dispose()
    {
        _probeResults.RunCompleted -= OnProbeRunCompleted;
        _confirmTimer.Dispose();
        base.Dispose();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Never run the first evaluation inside StartAsync: the host must not wait for the first capture.
        await Task.Yield();
        Emit(AuditEventId.ServiceLifecycle, AuditSeverity.Information, "SERVICE_STARTED", null);
        _inbox.Post(TriggerKind.Start);
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                var batch = await _inbox.WaitAsync(stoppingToken).ConfigureAwait(false);
                await EvaluateAsync(batch, stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal stop: StopAsync performs the rollback.
        }
    }

    // One correlation id per batch. An exception never ends the loop: it is audited and the next trigger retries.
    private async Task EvaluateAsync(TriggerBatch batch, CancellationToken ct)
    {
        _correlation = Correlation.New();
        _reloadOutcome = new PolicyReloadOutcome(false, null, null, NtmStatusCode.PolicyInvalid);
        try
        {
            await EvaluateCoreAsync(batch, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Fault(ex);
        }
        finally
        {
            foreach (var waiter in batch.ReloadWaiters)
            {
                _ = waiter.TrySetResult(_reloadOutcome);
            }

            if ((batch.Kinds & BarrierKind) != 0)
            {
                while (_barriers.TryDequeue(out var barrier))
                {
                    _ = barrier.TrySetResult();
                }
            }
        }
    }

    private void OnProbeRunCompleted() => _inbox.Post(TriggerKind.ProbesCompleted);

    private async Task EvaluateCoreAsync(TriggerBatch batch, CancellationToken ct)
    {
        var kinds = batch.Kinds & ~BarrierKind;
        if (kinds == TriggerKind.None)
        {
            return;
        }

        // A probe run ended and nothing else happened: publish the status again with its results (LastDiagnostics, the probe-derived
        // codes) and leave the policy, the snapshot and the routes alone. Before the first evaluation there is nothing to publish.
        if (kinds == TriggerKind.ProbesCompleted)
        {
            if (_machine.Current != ServiceState.Starting)
            {
                Publish();
            }

            return;
        }

        if (_machine.Current == ServiceState.Starting)
        {
            kinds |= TriggerKind.Start;
        }

        var start = (kinds & TriggerKind.Start) != 0;
        _networkGeneration = Math.Max(_networkGeneration, batch.NetworkGeneration);
        _observation = null;
        _applyCode = NtmStatusCode.Ok;
        ApplyPower(kinds);

        // 1. Policy (the state file is read first: loading an accepted policy rewrites it).
        if (start)
        {
            CheckStateFile();
            CheckDataDirectories();
        }

        _admin = ReadAdmin();
        var policyChanged = (kinds & PolicyTriggers) != 0 && await LoadPolicyAsync(ct).ConfigureAwait(false);

        // 2. Snapshot, VPN assessment and hysteresis.
        var captured = false;
        if ((kinds & SnapshotTriggers) != 0 || policyChanged)
        {
            captured = await CaptureAsync(ct).ConfigureAwait(false);
        }

        if (start)
        {
            await RecoverAsync(ct).ConfigureAwait(false);
        }
        else if (_recheckDegraded)
        {
            await TryClearDegradedAsync(ct).ConfigureAwait(false);
        }

        // 3-6 are the route path: a fault here makes the state Degraded (never a silent retry of a write).
        try
        {
            await RouteCycleAsync(start, captured, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
        {
            Fault(ex);
            _degraded = true;
            ToDegraded();
        }

        // 7. Publish.
        Publish();
    }

    private void ApplyPower(TriggerKind kinds)
    {
        if ((kinds & TriggerKind.Resumed) != 0)
        {
            // The tunnel is not trusted after a sleep: a fresh tracker needs two consistent assessments before the VPN is stable again.
            _probes.Resume();
            _sessionBase += _tracker.SessionGeneration;
            _tracker = new VpnStateTracker(_time, _options.VpnConfirmDelay);
            _ = _confirmTimer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        }
        else if ((kinds & TriggerKind.Suspended) != 0)
        {
            _probes.Pause();
        }
    }

    private void CheckStateFile()
    {
        _ = _stateFile.Read();
        if (_stateFile.IsCorrupt)
        {
            _degraded = true;
            Emit(AuditEventId.RollbackIncomplete, AuditSeverity.Error, "STATE_CORRUPT", "STATE_CORRUPT", ("reason", "StateFile"));
        }
    }

    // T22: the composition root already withheld the native route writer and the JSONL log from a directory that is not trusted;
    // the service reports it (1302) and stays Degraded for the life of the process (a fix needs new ACLs and a restart).
    private void CheckDataDirectories()
    {
        foreach (var kind in _data.Insecure)
        {
            _degraded = true;
            Emit(AuditEventId.ConflictSuspended, AuditSeverity.Error, "DATA_DIR_INSECURE", null, ("kind", kind));
        }
    }

    // Returns true when the effective policy (accepted revision or rejection reason) differs from the previous load.
    private async Task<bool> LoadPolicyAsync(CancellationToken ct)
    {
        PolicyValidationResult result;
        try
        {
            result = await _policies.LoadAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
        {
            Fault(ex);
            result = new PolicyValidationResult(null, [new PolicyIssue(PolicyErrorCode.PolicyReadError, IssueSeverity.Error, string.Empty)]);
        }

        _result = result;
        var policy = result.Policy;
        _reloadOutcome = new PolicyReloadOutcome(policy is not null, policy?.PolicyId, policy?.Revision, result.Code);
        var key = policy is null
            ? $"rejected:{string.Join(',', result.Issues.Select(i => i.Code))}"
            : $"accepted:{policy.PolicyId}:{policy.Revision}:{policy.ContentSha256}";
        if (key == _policyKey)
        {
            return false;
        }

        _policyKey = key;
        var previousRevision = _lastValid?.Revision;
        _lastValid = policy ?? _lastValid;

        // The audit scope is read from the published status: publish the policy first so 1200/1201 already carry it.
        Publish();
        if (policy is null)
        {
            var errors = string.Join(',', result.Issues.Where(i => i.Severity == IssueSeverity.Error).Select(i => i.Code));
            Emit(AuditEventId.PolicyRejectedOrExpired, AuditSeverity.Warning, result.IsMissing ? "NO_APPROVAL" : "POLICY_INVALID", key, ("errors", errors));
            return true;
        }

        // NFR-09: the accepted policy decides how large a log file may grow and how long the files are kept.
        _logs.Configure(policy.Logging.MaxLocalLogMiB * BytesPerMiB, policy.Logging.RetentionDays, _options.LogQuotaBytes);
        var cleared = await _routes.TryClearLatchAsync(policy.PolicyId, policy.Revision, ct).ConfigureAwait(false);
        Emit(
            AuditEventId.PolicyAccepted,
            AuditSeverity.Information,
            "POLICY_ACCEPTED",
            null,
            ("mode", policy.Mode.ToString()),
            ("killSwitch", Flag(policy.KillSwitch)),
            ("validUntilUtc", policy.Authorization.ValidUntilUtc?.ToString("O", CultureInfo.InvariantCulture) ?? "none"),
            ("latchCleared", Flag(cleared)));
        if (cleared)
        {
            // IT acknowledged the conflict with a newer revision: ownership of the vanished routes is dropped (a clean slate), so
            // the stale entries neither re-latch nor block the new plan.
            _ = await RollbackCoreAsync(null, "LatchCleared", ct).ConfigureAwait(false);
            _externalRemovals = 0;
            if (_machine.Current == ServiceState.Blocked)
            {
                _ = TryFire(ServiceTrigger.ItAcknowledged);
            }
        }

        _recheckDegraded = Degraded && previousRevision is { } previous && policy.Revision > previous;
        return true;
    }

    private AdminOverrides ReadAdmin()
    {
        try
        {
            return _adminSource.Read();
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
        {
            // Fail closed: no kill switch information, but the mode cap falls back to DiagnosticsOnly.
            return AdminOverrides.Default;
        }
    }

    // true when a snapshot was taken (even an incomplete one); false when the capture threw.
    private async Task<bool> CaptureAsync(CancellationToken ct)
    {
        var policy = _result?.Policy;
        var services = new List<string> { DefaultVendorService };
        services.AddRange((policy?.Vpn.ExpectedServiceNames ?? []).Where(n => !services.Contains(n, StringComparer.OrdinalIgnoreCase)));

        NetworkSnapshot? snapshot = null;
        try
        {
            snapshot = await _inventory.CaptureAsync(new CaptureOptions(ExecutionContextKind.Service, services, true), ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
        {
            // An exception is an incomplete picture: the VPN becomes Unknown and the gate closes.
            Fault(ex);
        }

        var raw = snapshot is null
            ? VpnAssessment.Unknown(VpnEvidence.SnapshotIncomplete)
            : new VpnAssessor(policy is null ? VpnIdentity.None : VpnIdentity.From(policy)).Assess(snapshot);
        _stableBefore = _tracker.Stable;
        var observation = _tracker.Observe(raw);
        _observation = observation;
        _raw = raw;
        if (observation.PendingConfirm)
        {
            _ = _confirmTimer.Change(_options.VpnConfirmDelay, Timeout.InfiniteTimeSpan);
        }

        if (snapshot is not null)
        {
            _snapshot = snapshot;
            // A snapshot only counts for the stable state it was taken in: while a change is pending it just refreshes Current.
            _snapshots.Update(snapshot, observation.PendingConfirm ? VpnState.Unknown : observation.Stable, raw.CandidateInterfaceIds.ToHashSet());
            _identity = policy is null ? null : NetworkIdentityEvaluator.Evaluate(snapshot, policy);
            _edge = ReadEdge() ?? _edge;
        }

        var rawChanged = raw.State != _lastRawState;
        _lastRawState = raw.State;
        var key = string.Join('|', raw.State, _networkGeneration, _identity?.AnyConfirmed);
        if (key != _netKey)
        {
            _netKey = key;
            Emit(
                AuditEventId.NetworkOrVpnChanged,
                AuditSeverity.Information,
                rawChanged ? "VPN_STATE_CHANGED" : "NETWORK_CHANGED",
                rawChanged ? $"vpn:{raw.State}" : "net",
                ("vpnState", raw.State.ToString()),
                ("confidence", raw.Confidence.ToString()),
                ("evidence", string.Join(',', raw.Evidence)),
                ("networkGeneration", Number(_networkGeneration)),
                ("vpnSessionGeneration", Number(VpnSessionGeneration)));
        }

        return snapshot is not null;
    }

    private EdgePolicyReport? ReadEdge()
    {
        try
        {
            return _edgeReader.Read(PolicyHive.Machine);
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
        {
            return null;
        }
    }

    private long VpnSessionGeneration => _sessionBase + _tracker.SessionGeneration;

    // Journal recovery: the state file may already have marked the service Degraded; Starting always ends here.
    private async Task RecoverAsync(CancellationToken ct)
    {
        var snapshot = _snapshot ?? new NetworkSnapshot(
            NetworkSnapshot.CurrentSchemaVersion, _time.GetUtcNow(), ExecutionContextKind.Service, false, ["capture-failed"], [], [], [], null, null, null);
        StartupResult result;
        try
        {
            result = await _startup.RunAsync(snapshot, _correlation, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
        {
            Fault(ex);
            result = new StartupResult(StartupOutcome.Degraded, false);
        }

        if (result.Outcome == StartupOutcome.Degraded)
        {
            _degraded = true;
        }

        if (Degraded)
        {
            ToDegraded();
            return;
        }

        _ = result.RolledBack ? Fire(ServiceTrigger.RevocationRequired, ServiceTrigger.RollbackCompleted) : Fire(ServiceTrigger.Initialized);
        if (result.Outcome == StartupOutcome.Blocked)
        {
            _ = Fire(ServiceTrigger.ConflictDetected);
        }
    }

    // B.3: Degraded clears only when a newer revision was accepted and a fresh recovery comes back clean.
    private async Task TryClearDegradedAsync(CancellationToken ct)
    {
        _recheckDegraded = false;
        _ = _stateFile.Read();
        var snapshot = _snapshot;
        if (snapshot is null || _stateFile.IsCorrupt || !_data.IsSecure)
        {
            return;
        }

        var result = await _startup.RunAsync(snapshot, _correlation, ct).ConfigureAwait(false);
        if (result.Outcome != StartupOutcome.Degraded)
        {
            _degraded = false;
            if (_machine.Current == ServiceState.Degraded)
            {
                _ = TryFire(ServiceTrigger.ItAcknowledged);
            }
        }
    }

    private async Task RouteCycleAsync(bool start, bool captured, CancellationToken ct)
    {
        var now = _time.GetUtcNow();
        var policy = _result?.Policy;
        var snapshot = _snapshot;

        // 3. Reconcile the routes this agent owns. Only against a capture taken in this batch: the cached snapshot predates our own
        // writes, so a batch without a capture would read a fresh route as removed and count the same observation twice (T05).
        // An incomplete capture proves no absence. Consecutive observations concern the routes owned now: with none left the count restarts.
        if (_routes.Ledger.Owned.Count == 0)
        {
            _externalRemovals = 0;
        }
        else if (!start && captured && snapshot is { Complete: true })
        {
            await ReconcileAsync(snapshot, policy, now, ct).ConfigureAwait(false);
        }

        // 4. Plan: the VPN counts as Unknown until the hysteresis confirmed it.
        var vpn = _tracker.PendingConfirm ? VpnAssessment.Unknown() : _raw ?? VpnAssessment.Unknown(VpnEvidence.SnapshotIncomplete);
        var mode = ModeResolver.Resolve(_result, _admin, now);
        NoteExpiry(mode, policy);
        RoutePlan? plan = null;
        GateDecision gate;
        if (policy is not null && snapshot is not null)
        {
            plan = _planner.Preview(snapshot, policy, new PlanningContext(vpn, _admin, _routes.Ledger, _networkGeneration, now));
            gate = plan.Gate;
            _identity = plan.Identity;
            NotePlan(plan);
        }
        else
        {
            gate = G0Gate.Evaluate(mode, vpn, _identity ?? NetworkIdentityResult.None, _routes.Ledger);
        }

        // 5. Decide.
        var status = policy is not null ? PolicyStatus.Valid : _result is null || _result.IsMissing ? PolicyStatus.Missing : PolicyStatus.Invalid;
        var ledger = _routes.Ledger;
        var decision = StateDecider.Decide(new DecisionInput(
            status, mode, (policy?.KillSwitch ?? false) || _admin.KillSwitch, ledger.Latch is not null, Degraded, gate, plan, ledger.Owned.Count, false));
        _decision = decision;

        // 6. Act.
        await ActAsync(decision, policy, snapshot, vpn, ModeLabel(mode, gate), ct).ConfigureAwait(false);
    }

    private async Task ReconcileAsync(NetworkSnapshot snapshot, ValidatedPolicy? policy, DateTimeOffset now, CancellationToken ct)
    {
        var findings = _routes.Reconcile(snapshot, _startup.BootUtc);
        List<ReconcileFinding> gone = [.. findings.Where(f => f.Status is OwnedRouteStatus.RemovedWithInterface or OwnedRouteStatus.GoneAfterReboot)];
        List<ReconcileFinding> removed = [.. findings.Where(f => f.Status == OwnedRouteStatus.RemovedExternal)];
        List<ReconcileFinding> replaced = [.. findings.Where(f => f.Status == OwnedRouteStatus.ReplacedOrModified)];

        if (gone.Count > 0)
        {
            // T08, T09: the route left with its interface or a reboot: ownership ends and the planner decides again.
            await _routes.RecordGoneAsync(gone, ct).ConfigureAwait(false);
            foreach (var finding in gone)
            {
                Emit(
                    AuditEventId.NetworkOrVpnChanged,
                    AuditSeverity.Information,
                    "NETWORK_CHANGED",
                    $"released:{finding.Route.ExceptionId}",
                    ("exceptionId", finding.Route.ExceptionId),
                    ("reason", finding.Status.ToString()));
            }
        }

        _externalRemovals = removed.Count > 0 ? _externalRemovals + 1 : 0;
        var terminated = SessionTerminatedAfterApply(snapshot, now);
        if (_routes.Ledger.Latch is null && (terminated || _externalRemovals >= RemovalsBeforeLatch))
        {
            var code = terminated ? NtmStatusCode.EnforcementSuspected : NtmStatusCode.RouteConflict;
            var route = removed.Count > 0 ? removed[0].Route : _routes.Ledger.Owned.MaxBy(o => o.AppliedUtc)!;
            await _routes.LatchConflictAsync(code, policy?.PolicyId ?? route.PolicyId, policy?.Revision ?? route.PolicyRevision, ct).ConfigureAwait(false);
            _externalRemovals = 0;
            _ = Fire(ServiceTrigger.ConflictDetected);
            Emit(
                AuditEventId.ConflictSuspended,
                AuditSeverity.Error,
                WireName.Of(code),
                $"{code}:{route.ExceptionId}",
                ("exceptionId", route.ExceptionId),
                ("classification", terminated ? "SessionTerminatedAfterApply" : nameof(OwnedRouteStatus.RemovedExternal)),
                ("vpnSessionGeneration", Number(VpnSessionGeneration)));
        }

        if (replaced.Count > 0 && !Degraded)
        {
            // Never deleted: the route is no longer provably ours.
            _degraded = true;
            ToDegraded();
            Emit(
                AuditEventId.ConflictSuspended,
                AuditSeverity.Error,
                "OWNERSHIP_AMBIGUOUS",
                $"OWNERSHIP_AMBIGUOUS:{replaced[0].Route.ExceptionId}",
                ("exceptionId", replaced[0].Route.ExceptionId),
                ("classification", nameof(OwnedRouteStatus.ReplacedOrModified)));
        }
    }

    // The VPN that was stably Connected is seen Disconnected within a minute of the last apply (the raw assessment: the unconfirmed state
    // already closes the gate and rolls the routes back, so waiting for the hysteresis would miss it), or the vendor logged a route
    // change after the apply.
    private bool SessionTerminatedAfterApply(NetworkSnapshot snapshot, DateTimeOffset now)
    {
        var owned = _routes.Ledger.Owned;
        if (owned.Count == 0)
        {
            return false;
        }

        var lastApply = owned.Max(o => o.AppliedUtc);
        if (now - lastApply > SessionTerminationWindow)
        {
            return false;
        }

        var disconnected = _observation?.Raw.State == VpnState.Disconnected && _stableBefore == VpnState.Connected;
        return disconnected || (snapshot.VendorEvents ?? []).Any(e => e.Id == VendorRouteChangeEvent && e.Utc >= lastApply);
    }

    private async Task ActAsync(Decision decision, ValidatedPolicy? policy, NetworkSnapshot? snapshot, VpnAssessment vpn, string reason, CancellationToken ct)
    {
        switch (decision.Action)
        {
            case RouteAction.None:
                Settle(decision.Target);
                return;
            case RouteAction.RollbackAll:
                if (await RollbackAsync(null, reason, ct).ConfigureAwait(false))
                {
                    Settle(decision.Target);
                }

                return;
        }

        // RollbackSubset, Apply and RollbackSubsetThenApply: only reachable with the gate open, hence with a policy and a snapshot.
        if (policy is null || snapshot is null)
        {
            return;
        }

        if (decision.RollbackIds is not null)
        {
            if (!await RollbackAsync(decision.RollbackIds, "Superseded", ct).ConfigureAwait(false))
            {
                return;
            }

            if (decision.Action == RouteAction.RollbackSubset)
            {
                Settle(decision.Target);
                return;
            }

            // The old route is gone: planning on the old picture would read it as a foreign conflict.
            snapshot = await RecaptureAsync(snapshot, ct).ConfigureAwait(false);
        }

        await ApplyAsync(policy, snapshot, vpn, ct).ConfigureAwait(false);
    }

    private async Task<NetworkSnapshot> RecaptureAsync(NetworkSnapshot previous, CancellationToken ct)
    {
        try
        {
            var fresh = await _inventory.CaptureAsync(CaptureOptions.RoutesAndInterfacesOnly(ExecutionContextKind.Service), ct).ConfigureAwait(false);
            _snapshot = fresh;
            return fresh;
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
        {
            Fault(ex);
            return previous;
        }
    }

    // Authorize re-runs G0 on a context built now (TOCTOU guard); the executor is reached only through RouteCoordinator.
    private async Task ApplyAsync(ValidatedPolicy policy, NetworkSnapshot snapshot, VpnAssessment vpn, CancellationToken ct)
    {
        var result = await _routes.ApplyAsync(
            snapshot, policy, () => new PlanningContext(vpn, ReadAdmin(), _routes.Ledger, _networkGeneration, _time.GetUtcNow()), ct).ConfigureAwait(false);
        var adds = result.Operations.Where(o => o.Action == PlannedAction.Add).ToList();
        switch (result.Outcome)
        {
            case ExecutionOutcome.Applied:
                if (EnterApplying() && Fire(ServiceTrigger.ApplySucceeded))
                {
                    foreach (var op in adds.Where(o => o.Status == RouteWriteStatus.Ok))
                    {
                        Emit(
                            AuditEventId.ExceptionApplied,
                            AuditSeverity.Information,
                            "EXCEPTION_APPLIED",
                            null,
                            ("exceptionId", op.ExceptionId),
                            ("prefix", op.Key.Destination.ToString()),
                            ("interfaceGuid", op.Key.InterfaceId.ToString()));
                    }
                }

                break;
            case ExecutionOutcome.NothingToDo:
                Settle(ServiceState.Healthy);
                break;
            case ExecutionOutcome.RolledBack:
                _applyCode = result.Code;
                EmitApplyRollback(adds);
                _ = EnterApplying() && Fire(ServiceTrigger.ApplyRolledBack);
                break;
            case ExecutionOutcome.Blocked:
                // OS denial or a route that vanished right after the write: latched by the executor, never retried (T05).
                _applyCode = result.Code;
                EmitApplyRollback(adds);
                Emit(
                    AuditEventId.ConflictSuspended,
                    AuditSeverity.Error,
                    WireName.Of(result.Code),
                    WireName.Of(result.Code),
                    ("classification", "ApplyBlocked"),
                    ("vpnSessionGeneration", Number(VpnSessionGeneration)));
                _ = Fire(ServiceTrigger.ConflictDetected);
                break;
            case ExecutionOutcome.Degraded:
                _degraded = true;
                Emit(AuditEventId.RollbackIncomplete, AuditSeverity.Error, "ROLLBACK_INCOMPLETE", "ROLLBACK_INCOMPLETE", ("reason", "Apply"));
                _ = EnterApplying() && Fire(ServiceTrigger.RollbackIncomplete);
                break;
            default:
                // Refused: nothing was written. The state only leaves "gate open" so the status shows why.
                _applyCode = result.Code;
                Emit(
                    AuditEventId.ConflictSuspended,
                    AuditSeverity.Warning,
                    "ROUTE_GUARD_REFUSED",
                    $"refused:{result.Refusal}",
                    ("reason", result.Refusal == RefusalReason.None ? "GateClosed" : result.Refusal.ToString()));
                Settle(ServiceState.AwaitingApproval);
                break;
        }
    }

    private void EmitApplyRollback(List<RouteOperationResult> adds)
    {
        var count = adds.Count(o => o.Status == RouteWriteStatus.Ok);
        if (count > 0)
        {
            Emit(AuditEventId.RollbackCompleted, AuditSeverity.Information, "ROLLBACK_COMPLETED", null, ("count", Number(count)), ("reason", "ApplyFailed"));
        }
    }

    // RollingBack and back. false when the rollback did not complete (Degraded) or the state machine refused a step.
    private async Task<bool> RollbackAsync(IReadOnlyCollection<string>? exceptionIds, string reason, CancellationToken ct)
    {
        // A Degraded service stays Degraded; it only removes what a revocation demands. A rollback cut short by a stop request left the
        // machine in RollingBack: it simply continues from there.
        var held = _machine.Current == ServiceState.Degraded;
        if (!held && _machine.Current != ServiceState.RollingBack && !Fire(ServiceTrigger.RevocationRequired))
        {
            return false;
        }

        var result = await RollbackCoreAsync(exceptionIds, reason, ct).ConfigureAwait(false);
        if (result.Outcome == RollbackOutcome.Incomplete)
        {
            _ = held || Fire(ServiceTrigger.RollbackIncomplete);
            return false;
        }

        return held || Fire(ServiceTrigger.RollbackCompleted);
    }

    private async Task<RollbackResult> RollbackCoreAsync(IReadOnlyCollection<string>? exceptionIds, string reason, CancellationToken ct)
    {
        var result = await _routes.RollbackAsync(exceptionIds, ct).ConfigureAwait(false);
        switch (result.Outcome)
        {
            case RollbackOutcome.Incomplete:
                _degraded = true;
                Emit(
                    AuditEventId.RollbackIncomplete,
                    AuditSeverity.Error,
                    "ROLLBACK_INCOMPLETE",
                    "ROLLBACK_INCOMPLETE",
                    ("remaining", Number(result.SkippedAmbiguous.Count)),
                    ("reason", reason));
                break;
            case RollbackOutcome.Completed:
                Emit(AuditEventId.RollbackCompleted, AuditSeverity.Information, "ROLLBACK_COMPLETED", null, ("count", Number(result.Operations.Count)), ("reason", reason));
                break;
        }

        return result;
    }

    private bool EnterApplying() => Fire(Path(_machine.Current, ServiceState.Applying));

    // Moves the state machine to a settled state without any route action.
    private void Settle(ServiceState target)
    {
        switch (target)
        {
            case ServiceState.Blocked:
                if (_machine.Current != ServiceState.Blocked)
                {
                    _ = Fire(ServiceTrigger.ConflictDetected);
                }

                return;
            case ServiceState.Degraded:
                ToDegraded();
                return;
            default:
                _ = Fire(Path(_machine.Current, target));
                return;
        }
    }

    private static ServiceTrigger[] Path(ServiceState from, ServiceState to)
    {
        if (from == to)
        {
            return [];
        }

        ServiceTrigger[]? direct = (from, to) switch
        {
            (ServiceState.Starting, ServiceState.Monitoring) => [ServiceTrigger.Initialized],
            (ServiceState.AwaitingApproval, ServiceState.Monitoring) => [ServiceTrigger.ActivePolicyWithdrawn],
            (ServiceState.Healthy or ServiceState.Blocked or ServiceState.Degraded, ServiceState.Monitoring) =>
                [ServiceTrigger.RevocationRequired, ServiceTrigger.RollbackCompleted],
            (ServiceState.Monitoring, ServiceState.AwaitingApproval) => [ServiceTrigger.ActivePolicyReady],
            (ServiceState.Monitoring, ServiceState.Applying) => [ServiceTrigger.ActivePolicyReady, ServiceTrigger.GateOpened],
            (ServiceState.AwaitingApproval or ServiceState.Healthy, ServiceState.Applying) => [ServiceTrigger.GateOpened],
            (ServiceState.AwaitingApproval, ServiceState.Healthy) => [ServiceTrigger.GateOpened, ServiceTrigger.ApplySucceeded],
            (ServiceState.Monitoring, ServiceState.Healthy) =>
                [ServiceTrigger.ActivePolicyReady, ServiceTrigger.GateOpened, ServiceTrigger.ApplySucceeded],
            _ => null,
        };

        // Everything else goes through Monitoring (the states that have no direct step cannot occur between two batches).
        return direct ?? (from == ServiceState.Monitoring || to == ServiceState.Monitoring ? [] : [.. Path(from, ServiceState.Monitoring), .. Path(ServiceState.Monitoring, to)]);
    }

    // Degraded from any state: the table has no single trigger for Monitoring and Blocked, so those pass through RollingBack.
    private void ToDegraded()
    {
        if (_machine.Current != ServiceState.Degraded && !TryFire(ServiceTrigger.AmbiguityDetected))
        {
            _ = TryFire(ServiceTrigger.RevocationRequired, ServiceTrigger.RollbackIncomplete);
        }
    }

    // An illegal transition is a defect: audit it, mark the service Degraded and let the caller skip the action.
    private bool Fire(params ServiceTrigger[] triggers)
    {
        foreach (var trigger in triggers)
        {
            var transition = _machine.Fire(trigger);
            if (!transition.Allowed)
            {
                _degraded = true;
                Emit(
                    AuditEventId.ServiceLifecycle,
                    AuditSeverity.Error,
                    "STATE_MACHINE_VIOLATION",
                    "STATE_MACHINE_VIOLATION",
                    ("reason", $"{transition.From}:{trigger}"));
                ToDegraded();
                return false;
            }
        }

        return true;
    }

    private bool TryFire(params ServiceTrigger[] triggers)
    {
        foreach (var trigger in triggers)
        {
            if (!_machine.Fire(trigger).Allowed)
            {
                return false;
            }
        }

        return true;
    }

    private void NoteExpiry(ModeDecision mode, ValidatedPolicy? policy)
    {
        var expired = mode.Reason == ModeReason.AuthorizationExpired && policy is not null;
        var key = expired ? $"{policy!.PolicyId}:{policy.Revision}:{policy.ContentSha256}" : null;
        if (key is not null && key != _expiredKey)
        {
            Emit(AuditEventId.PolicyRejectedOrExpired, AuditSeverity.Warning, "POLICY_EXPIRED", key, ("reason", "AuthorizationExpired"));
        }

        _expiredKey = key;
    }

    // 1300 when the set of planned operations changes (a plan with nothing to say is not announced).
    private void NotePlan(RoutePlan plan)
    {
        var key = string.Join(';', plan.Operations.OrderBy(o => o.ExceptionId, StringComparer.Ordinal).Select(o => $"{o.ExceptionId}:{o.Action}:{o.Reject}"));
        if (key == _planKey)
        {
            return;
        }

        _planKey = key;
        int Count(PlannedAction action) => plan.Operations.Count(o => o.Action == action);
        var (adds, removes, preexisting, rejected) = (Count(PlannedAction.Add), Count(PlannedAction.Remove), Count(PlannedAction.SkipPreexisting), Count(PlannedAction.Reject));
        if (adds + removes + preexisting + rejected > 0)
        {
            Emit(
                AuditEventId.PlanGenerated,
                AuditSeverity.Information,
                "PLAN_GENERATED",
                null,
                ("adds", Number(adds)),
                ("removes", Number(removes)),
                ("preexisting", Number(preexisting)),
                ("rejected", Number(rejected)));
        }
    }

    private static string ModeLabel(ModeDecision mode, GateDecision gate) =>
        mode.Reason == ModeReason.Approved ? (gate.IsOpen ? "Superseded" : "GateClosed") : mode.Reason.ToString();

    // 7. Publish: one immutable ServiceStatus, then the probe set and the expiry timer follow the policy in force.
    private void Publish()
    {
        var now = _time.GetUtcNow();
        var policy = _result?.Policy;
        var ledger = _routes.Ledger;
        var mode = ModeResolver.Resolve(_result, _admin, now);

        List<NtmStatusCode> conditions = [_applyCode];
        if (Degraded || !ledger.Healthy)
        {
            conditions.Add(NtmStatusCode.RollbackIncomplete);
        }

        if (ledger.Latch is { } latch)
        {
            conditions.Add(latch.Code);
        }

        if (_decision is { } decision && decision.Target is not (ServiceState.Blocked or ServiceState.Degraded))
        {
            conditions.Add(decision.Code);
        }

        if (_tracker.Stable == VpnState.Unknown)
        {
            conditions.Add(NtmStatusCode.VpnStateUnknown);
        }

        var resolution = StatusCodeResolver.Resolve(conditions, _probeResults.Latest);
        _statusStore.Publish(new ServiceStatus(
            _machine.Current,
            resolution.Code,
            resolution.Reasons,
            _raw,
            _tracker.Stable,
            policy is null ? null : _identity,
            Summarize(policy, mode),
            _edge,
            policy is not null && _edge is not null ? BrowserPolicyEvaluator.Evaluate(_edge, policy.Browser) : null,
            _probeResults.Last,
            ledger.Owned.Count,
            _networkGeneration,
            VpnSessionGeneration,
            now));
        _probes.SetPolicy(policy);
        _expiry.Rearm(policy, now);
    }

    // The summary shows the effective mode. After a rejected load the last accepted id and revision stay visible as "not valid".
    private PolicySummary? Summarize(ValidatedPolicy? policy, ModeDecision mode)
    {
        if (policy is not null)
        {
            return new PolicySummary(
                policy.PolicyId,
                policy.Revision,
                mode.EffectiveMode,
                policy.KillSwitch || _admin.KillSwitch,
                policy.Authorization.ValidUntilUtc,
                true,
                [.. policy.Authorization.ApprovedCapabilities],
                [.. policy.Health.Targets.Where(t => t.Context == ExecutionContextKind.Service).Select(t => new ProbeRef(t.Id, t.Protocol, t.Context, t.Owner, t.Expect, t.ViaProxy))],
                [.. policy.Network.RouteExceptions.Select(e => e.Id)]);
        }

        return _lastValid is { } last
            ? new PolicySummary(last.PolicyId, last.Revision, PolicyMode.DiagnosticsOnly, _admin.KillSwitch, null, false, [], [], [])
            : null;
    }

    private void Fault(Exception ex) =>
        Emit(
            AuditEventId.ServiceLifecycle,
            AuditSeverity.Error,
            "SERVICE_FAULT",
            "SERVICE_FAULT",
            ("exceptionType", $"{ex.GetType().Name}:0x{ex.HResult:X8}"));

    private void Emit(AuditEventId id, AuditSeverity severity, string code, string? rateKey, params (string Key, string Value)[] context) =>
        _audit.Write(new AuditEntry(id, severity, code, _correlation, context.ToDictionary(c => c.Key, c => c.Value, StringComparer.Ordinal), rateKey));

    private static string Number(long value) => value.ToString(CultureInfo.InvariantCulture);

    private static string Flag(bool value) => value ? "true" : "false";
}
