using Ntm.Core.Vpn;

namespace Ntm.Service.Orchestration;

// Raw = the assessment just observed; Stable = last confirmed state (the orchestrator gates on Unknown while PendingConfirm).
internal sealed record VpnObservation(VpnAssessment Raw, VpnState Stable, bool PendingConfirm, bool Changed);

// Two-sample hysteresis: a raw state that differs from the stable one is promoted only when seen again at least
// confirmDelay after it was first seen. Unknown raw is fail-safe: stable drops to Unknown at once and pending resets.
// Not thread-safe: called from the single orchestrator loop.
internal sealed class VpnStateTracker(TimeProvider time, TimeSpan confirmDelay)
{
    private VpnState? _pendingState;
    private DateTimeOffset _pendingSince;

    public VpnState Stable { get; private set; }

    public long SessionGeneration { get; private set; }

    public bool PendingConfirm => _pendingState is not null;

    public VpnObservation Observe(VpnAssessment raw)
    {
        ArgumentNullException.ThrowIfNull(raw);

        var state = raw.State;
        if (state == Stable || state == VpnState.Unknown)
        {
            _pendingState = null;
            return Settle(raw, state);
        }

        var now = time.GetUtcNow();
        if (_pendingState != state)
        {
            _pendingState = state;
            _pendingSince = now;
            return new VpnObservation(raw, Stable, PendingConfirm: true, Changed: false);
        }

        if (now - _pendingSince < confirmDelay)
        {
            return new VpnObservation(raw, Stable, PendingConfirm: true, Changed: false);
        }

        _pendingState = null;
        if (state == VpnState.Connected)
        {
            SessionGeneration++;
        }

        return Settle(raw, state);
    }

    private VpnObservation Settle(VpnAssessment raw, VpnState stable)
    {
        var changed = stable != Stable;
        Stable = stable;
        return new VpnObservation(raw, stable, PendingConfirm: false, Changed: changed);
    }
}
