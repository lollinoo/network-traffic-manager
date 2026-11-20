namespace Ntm.Core.Inventory;

public enum DiffArea { Interface, Address, Route, Dns, Nrpt, DefaultRoute }

public enum ChangeKind { Added, Removed, Modified }

public enum DiffTag { ExpectedVpnChange, PhysicalChanged, Unattributed, Noise }

public enum DiffFinding { DefaultOwnerChangedV4, DefaultOwnerChangedV6, Ipv6PathOutsideTunnel, IdentityAmbiguous, ContextMismatch }

public sealed record FieldChange(string Field, string? Before, string? After);

public sealed record DiffEntry(DiffArea Area, ChangeKind Kind, string Key, DiffTag Tag, IReadOnlyList<FieldChange> Fields);

public sealed record SnapshotDiff(
    IReadOnlyList<DiffEntry> Changes, IReadOnlyDictionary<DiffArea, int> CountsByArea, IReadOnlyList<DiffFinding> Findings)
{
    public bool HasSignificantChanges => Changes.Any(c => c.Tag != DiffTag.Noise);
}
