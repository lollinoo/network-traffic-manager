using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace Ntm.Windows.Security;

// Pure ACL evaluation over a security descriptor; no disk or OS access.
public static class AclInspector
{
    private const string TrustedInstallerSid = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    private const string ServiceName = "NetworkTrafficManager";

    // GENERIC_ALL and GENERIC_WRITE survive in the raw mask of an unmapped ACE.
    private const int GenericAll = 0x10000000;
    private const int GenericWrite = 0x40000000;

    private const FileSystemRights WriteRights =
        FileSystemRights.WriteData
        | FileSystemRights.AppendData
        | FileSystemRights.WriteExtendedAttributes
        | FileSystemRights.WriteAttributes
        | FileSystemRights.Delete
        | FileSystemRights.DeleteSubdirectoriesAndFiles
        | FileSystemRights.ChangePermissions
        | FileSystemRights.TakeOwnership
        | (FileSystemRights)GenericAll
        | (FileSystemRights)GenericWrite;

    public static IReadOnlySet<SecurityIdentifier> PolicyWriters { get; } = new[]
    {
        new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
        new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
        new SecurityIdentifier(TrustedInstallerSid),
    }.ToFrozenSet();

    public static IReadOnlySet<SecurityIdentifier> StateWriters { get; } =
        PolicyWriters.Append(ServiceSid(ServiceName)).ToFrozenSet();

    // Returns the reason the descriptor is unsafe, or null when only trusted writers can modify the object.
    public static string? FindViolation(FileSystemSecurity security, IReadOnlySet<SecurityIdentifier> trustedWriters)
    {
        ArgumentNullException.ThrowIfNull(security);
        ArgumentNullException.ThrowIfNull(trustedWriters);

        var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (owner is null || !trustedWriters.Contains(owner))
        {
            return $"owner {owner?.Value ?? "(none)"} is not trusted";
        }

        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow
                || (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0
                || (rule.FileSystemRights & WriteRights) == 0
                || (rule.IdentityReference is SecurityIdentifier sid && trustedWriters.Contains(sid)))
            {
                continue;
            }

            return $"untrusted principal {rule.IdentityReference.Value} can write ({rule.FileSystemRights})";
        }

        return null;
    }

    // Windows derives a virtual service account SID as S-1-5-80 + SHA1(UTF-16LE(UPPER(name))) as five uint32.
    [SuppressMessage("Security", "CA5350:Do Not Use Weak Cryptographic Algorithms", Justification = "Windows itself defines the virtual service SID as a SHA-1 derivation; not a security use.")]
    public static SecurityIdentifier ServiceSid(string serviceName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);

        var hash = SHA1.HashData(Encoding.Unicode.GetBytes(serviceName.ToUpperInvariant()));
        var parts = new string[5];
        for (var i = 0; i < parts.Length; i++)
        {
            parts[i] = BitConverter.ToUInt32(hash, i * 4).ToString(CultureInfo.InvariantCulture);
        }

        return new SecurityIdentifier("S-1-5-80-" + string.Join('-', parts));
    }
}
