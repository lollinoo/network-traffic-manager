using Ntm.Core.Policy;
using Ntm.Core.Ports;

namespace Ntm.Service.Tests.Fakes;

// The GPO values. Starts as AdminOverrides.Default (no kill switch, DiagnosticsOnly cap): active-route tests opt in with
// AllowApprovedRoutes().
public sealed class FakeAdminOverridesSource : IAdminOverridesSource
{
    private AdminOverrides _current = AdminOverrides.Default;
    private int _readCount;

    public int ReadCount => Volatile.Read(ref _readCount);

    public AdminOverrides Current
    {
        get => Volatile.Read(ref _current);
        set => Volatile.Write(ref _current, value);
    }

    public void AllowApprovedRoutes() => Current = Current with { MaxMode = PolicyMode.ApprovedRoutes };

    public void SetKillSwitch(bool on) => Current = Current with { KillSwitch = on };

    public AdminOverrides Read()
    {
        Interlocked.Increment(ref _readCount);
        return Current;
    }
}
