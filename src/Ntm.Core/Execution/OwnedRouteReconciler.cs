using Ntm.Core.Inventory;

namespace Ntm.Core.Execution;

// Stub; implemented by slice C-RECON (M6).
public static class OwnedRouteReconciler
{
    public static readonly TimeSpan AgeTolerance = TimeSpan.FromSeconds(5);

    public static IReadOnlyList<ReconcileFinding> Classify(IReadOnlyList<OwnedRoute> owned, NetworkSnapshot live, DateTimeOffset bootUtc)
        => throw new NotImplementedException();
}
