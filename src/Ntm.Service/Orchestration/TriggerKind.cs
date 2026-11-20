namespace Ntm.Service.Orchestration;

[Flags]
internal enum TriggerKind
{
    None = 0,
    Start = 1,
    PolicyReload = 2,
    PolicyPoll = 4,
    NetworkChanged = 8,
    Resumed = 16,
    Suspended = 32,
    VpnConfirm = 64,
    Expiry = 128,

    // A probe run ended: only the status is published again (no policy read, capture or route cycle).
    ProbesCompleted = 256,
}
