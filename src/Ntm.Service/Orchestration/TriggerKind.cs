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
}
