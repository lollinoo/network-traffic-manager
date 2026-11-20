using System.Globalization;
using Ntm.Core.Codes;
using Ntm.Core.Execution;
using Ntm.Core.Inventory;
using Ntm.Service.Audit;
using Ntm.Service.Routing;

namespace Ntm.Service.Orchestration;

internal enum StartupOutcome { Clean, Blocked, Degraded }

// RolledBack: an uncommitted batch (crash mid-apply, T10) was removed; the caller moves the state machine through RollingBack.
internal sealed record StartupResult(StartupOutcome Outcome, bool RolledBack);

// Journal recovery of the Starting phase (T09, T10, T22): maps the Core RecoveryResult to Clean / Blocked / Degraded and rolls back
// an uncommitted batch. It never writes routes of its own and never deletes anything when the outcome is Degraded.
internal sealed class StartupRecovery(RouteCoordinator routes, IAuditLog audit, TimeProvider time, DateTimeOffset? bootUtc = null)
{
    // ActiveStore routes do not survive a reboot: an owned route applied before this instant AND absent from the live table is gone
    // (a route still listed is never released by this heuristic, so a backward clock step cannot orphan it). Tests pass an instant.
    public DateTimeOffset BootUtc { get; } = bootUtc ?? time.GetUtcNow() - TimeSpan.FromMilliseconds(Environment.TickCount64);

    public async Task<StartupResult> RunAsync(NetworkSnapshot snapshot, string correlationId, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(correlationId);

        var recovery = await routes.RecoverAsync(snapshot, BootUtc, ct).ConfigureAwait(false);
        if (recovery.Outcome == ExecutionOutcome.Degraded)
        {
            var code = recovery.Ledger.Healthy ? "OWNERSHIP_AMBIGUOUS" : "STATE_CORRUPT";
            Emit(AuditEventId.RollbackIncomplete, AuditSeverity.Error, code, correlationId, ("reason", recovery.Ledger.Healthy ? "Ambiguous" : "Journal"));
            return new StartupResult(StartupOutcome.Degraded, false);
        }

        var rolledBack = false;
        if (recovery.UncommittedBatchPresent)
        {
            // The batch was never verified: every owned route goes (the normal evaluation re-applies what is still wanted).
            var rollback = await routes.RollbackAsync(null, ct).ConfigureAwait(false);
            if (rollback.Outcome == RollbackOutcome.Incomplete)
            {
                Emit(AuditEventId.RollbackIncomplete, AuditSeverity.Error, "ROLLBACK_INCOMPLETE", correlationId,
                    ("remaining", Number(rollback.SkippedAmbiguous.Count)), ("reason", "Recovery"));
                return new StartupResult(StartupOutcome.Degraded, false);
            }

            rolledBack = rollback.Operations.Count > 0;
            if (rolledBack)
            {
                Emit(AuditEventId.RollbackCompleted, AuditSeverity.Information, "RECOVERY_ROLLBACK", correlationId,
                    ("count", Number(rollback.Operations.Count)), ("reason", "UncommittedBatch"));
            }
        }

        if (recovery.Outcome == ExecutionOutcome.Blocked)
        {
            Emit(AuditEventId.ConflictSuspended, AuditSeverity.Error, WireName.Of(recovery.Code), correlationId, ("reason", "Latched"));
            return new StartupResult(StartupOutcome.Blocked, rolledBack);
        }

        return new StartupResult(StartupOutcome.Clean, rolledBack);
    }

    private static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);

    private void Emit(AuditEventId id, AuditSeverity severity, string code, string correlationId, params (string Key, string Value)[] context) =>
        audit.Write(new AuditEntry(id, severity, code, correlationId, context.ToDictionary(c => c.Key, c => c.Value, StringComparer.Ordinal), code));
}
