using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Extensions.Hosting.WindowsServices;

namespace Ntm.Service.Hosting;

// Global named mutex: at most one console instance per machine. The guard is the existence of the named object (never
// owned), so it has no thread affinity and an abandoned owner cannot matter. The mutex gets an explicit DACL (SYSTEM and
// Administrators only), so a standard user can neither open nor take over the real one.
// Under the SCM there is already exactly one instance, so a mutex that someone else pre-created (a standard user squatting
// the global name, as a mutex or as any other named object, to keep the service from starting) must never stop it: that case
// is a guard with Squatted = true.
internal sealed class SingleInstanceGuard : IDisposable
{
    public const string DefaultName = @"Global\CompanyX.NetworkTrafficManager.Service";

    private readonly Mutex? _mutex;

    private SingleInstanceGuard(Mutex? mutex, bool squatted)
    {
        _mutex = mutex;
        Squatted = squatted;
    }

    // True when the name was taken by an untrusted account (service mode only); the caller should audit it.
    public bool Squatted { get; }

    // Null when another instance already holds the name.
    public static SingleInstanceGuard? TryAcquire(string name = DefaultName) =>
        TryAcquire(name, WindowsServiceHelpers.IsWindowsService(), TrustedOwners());

    internal static SingleInstanceGuard? TryAcquire(string name, bool serviceMode, IReadOnlyCollection<SecurityIdentifier> trustedOwners)
    {
        var security = new MutexSecurity();
        security.AddAccessRule(new MutexAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), MutexRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new MutexAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), MutexRights.FullControl, AccessControlType.Allow));

        Mutex mutex;
        bool createdNew;
        try
        {
            mutex = MutexAcl.Create(initiallyOwned: false, name, out createdNew, security);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or WaitHandleCannotBeOpenedException)
        {
            // Created by another account with a restrictive ACL, or an object of another kind (event, semaphore) under the same
            // name: our own (SYSTEM/Administrators) mutex is always openable, so under the SCM this is a squatter and for a
            // console run the start is refused.
            return serviceMode ? new SingleInstanceGuard(null, squatted: true) : null;
        }

        if (createdNew)
        {
            return new SingleInstanceGuard(mutex, squatted: false);
        }

        var trusted = !serviceMode || IsOwnedByAny(mutex, trustedOwners);
        mutex.Dispose();
        return trusted ? null : new SingleInstanceGuard(null, squatted: true);
    }

    public void Dispose() => _mutex?.Dispose();

    private static List<SecurityIdentifier> TrustedOwners()
    {
        var owners = new List<SecurityIdentifier>
        {
            new(WellKnownSidType.LocalSystemSid, null),
            new(WellKnownSidType.BuiltinAdministratorsSid, null),
        };
        if (WindowsIdentity.GetCurrent().User is { } self)
        {
            owners.Add(self);
        }

        return owners;
    }

    private static bool IsOwnedByAny(Mutex mutex, IReadOnlyCollection<SecurityIdentifier> trustedOwners)
    {
        try
        {
            return mutex.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier owner && trustedOwners.Contains(owner);
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }
}
