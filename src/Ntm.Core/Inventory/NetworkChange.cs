namespace Ntm.Core.Inventory;

[Flags]
public enum NetworkChangeKinds
{
    None = 0,
    Initial = 1,
    Route = 2,
    Interface = 4,
    Address = 8,
    Resume = 16,
}

public sealed record NetworkChangeSignal(long Generation, NetworkChangeKinds Kinds, DateTimeOffset AtUtc);
