using System.Security.AccessControl;
using System.Security.Principal;
using Ntm.Service.Audit;
using Ntm.Service.Hosting;

namespace Ntm.Service.Tests.Hosting;

public class SingleInstanceGuardTests
{
    private static string UniqueName() => @"Local\Ntm.Tests." + Guid.NewGuid().ToString("N");

    [Fact]
    public void TryAcquire_FirstCall_ReturnsGuard()
    {
        using var guard = SingleInstanceGuard.TryAcquire(UniqueName());

        Assert.NotNull(guard);
    }

    [Fact]
    public void TryAcquire_WhileHeldInProcess_ReturnsNull()
    {
        var name = UniqueName();
        using var first = SingleInstanceGuard.TryAcquire(name);

        using var second = SingleInstanceGuard.TryAcquire(name);

        Assert.NotNull(first);
        Assert.Null(second);
    }

    [Fact]
    public void TryAcquire_AfterDispose_AcquiresAgain()
    {
        var name = UniqueName();
        SingleInstanceGuard.TryAcquire(name)!.Dispose();

        using var again = SingleInstanceGuard.TryAcquire(name);

        Assert.NotNull(again);
    }

    [Fact]
    public void Dispose_CalledTwice_DoesNotThrow()
    {
        var guard = SingleInstanceGuard.TryAcquire(UniqueName())!;

        guard.Dispose();
        guard.Dispose();
    }

    [Fact]
    public void TryAcquire_DifferentNames_AreIndependent()
    {
        using var a = SingleInstanceGuard.TryAcquire(UniqueName());
        using var b = SingleInstanceGuard.TryAcquire(UniqueName());

        Assert.NotNull(a);
        Assert.NotNull(b);
    }

    [Fact]
    public void DefaultName_IsTheGlobalServiceMutex()
    {
        Assert.Equal(@"Global\CompanyX.NetworkTrafficManager.Service", SingleInstanceGuard.DefaultName);
    }

    [Fact]
    public void TryAcquire_CreatesTheMutexWithADaclForSystemAndAdministratorsOnly()
    {
        var name = UniqueName();
        using var guard = SingleInstanceGuard.TryAcquire(name);

        using var mutex = MutexAcl.OpenExisting(name, MutexRights.ReadPermissions);
        var sids = mutex.GetAccessControl()
            .GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .Cast<MutexAccessRule>()
            .Select(r => r.IdentityReference.Value)
            .Order()
            .ToArray();

        Assert.NotNull(guard);
        Assert.False(guard.Squatted);
        Assert.Equal(["S-1-5-18", "S-1-5-32-544"], sids);
    }

    [Fact]
    public void TryAcquire_ServiceMode_MutexOwnedByAnUntrustedAccount_IsSquattedAndStartsAnyway()
    {
        var name = UniqueName();
        using var squatter = new Mutex(initiallyOwned: false, name, out _);

        using var guard = SingleInstanceGuard.TryAcquire(name, serviceMode: true, [new SecurityIdentifier(WellKnownSidType.WorldSid, null)]);

        Assert.NotNull(guard);
        Assert.True(guard.Squatted);
    }

    [Fact]
    public void TryAcquire_ServiceMode_MutexOwnedByATrustedAccount_IsHeld()
    {
        var name = UniqueName();
        using var other = new Mutex(initiallyOwned: false, name, out _);
        var owner = (SecurityIdentifier)other.GetAccessControl().GetOwner(typeof(SecurityIdentifier))!;

        using var guard = SingleInstanceGuard.TryAcquire(name, serviceMode: true, [owner]);

        Assert.Null(guard);
    }

    [Fact]
    public void TryAcquire_ServiceMode_MutexWeCannotOpen_IsSquattedAndStartsAnyway()
    {
        var name = UniqueName();
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var security = new MutexSecurity();
        security.AddAccessRule(new MutexAccessRule(system, MutexRights.FullControl, AccessControlType.Allow));
        using var locked = MutexAcl.Create(initiallyOwned: false, name, out _, security);

        using var guard = SingleInstanceGuard.TryAcquire(name, serviceMode: true, [system]);

        Assert.NotNull(guard);
        Assert.True(guard.Squatted);
    }

    // Any user can create a named event or semaphore with the guard's name: opening it as a mutex then fails with
    // WaitHandleCannotBeOpenedException, which must never crash the service at every start (denial of service).
    public static TheoryData<string> ForeignObjectKinds() => new() { "event", "semaphore" };

    private static WaitHandle CreateForeignObject(string kind, string name) =>
        kind == "event" ? new EventWaitHandle(false, EventResetMode.ManualReset, name) : new Semaphore(0, 1, name);

    [Theory]
    [MemberData(nameof(ForeignObjectKinds))]
    public void TryAcquire_ServiceMode_SameNameObjectOfAnotherKind_IsSquattedAndStartsAnyway(string kind)
    {
        var name = UniqueName();
        using var squatter = CreateForeignObject(kind, name);

        using var guard = SingleInstanceGuard.TryAcquire(name, serviceMode: true, [new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null)]);

        Assert.NotNull(guard);
        Assert.True(guard.Squatted);
    }

    [Theory]
    [MemberData(nameof(ForeignObjectKinds))]
    public void TryAcquire_ConsoleMode_SameNameObjectOfAnotherKind_RefusesToStart(string kind)
    {
        var name = UniqueName();
        using var squatter = CreateForeignObject(kind, name);

        using var guard = SingleInstanceGuard.TryAcquire(name, serviceMode: false, [new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null)]);

        Assert.Null(guard);
    }

    [Fact]
    public void AuditSquatted_SquattedGuard_WritesOneWarningWithoutAnyCallerIdentity()
    {
        var name = UniqueName();
        using var squatter = new Mutex(initiallyOwned: false, name, out _);
        using var guard = SingleInstanceGuard.TryAcquire(name, serviceMode: true, [new SecurityIdentifier(WellKnownSidType.WorldSid, null)]);
        var log = new RecordingAuditLog();

        Program.AuditSquatted(guard!, log);

        var entry = Assert.Single(log.Entries);
        Assert.Equal(AuditEventId.IpcAccessDenied, entry.EventId);
        Assert.Equal(AuditSeverity.Warning, entry.Severity);
        Assert.Equal("SINGLE_INSTANCE_SQUATTED", entry.Code);
        Assert.False(string.IsNullOrEmpty(entry.CorrelationId));
        Assert.Null(entry.Context);
    }

    [Fact]
    public void AuditSquatted_GuardThatOwnsTheName_WritesNothing()
    {
        using var guard = SingleInstanceGuard.TryAcquire(UniqueName());
        var log = new RecordingAuditLog();

        Program.AuditSquatted(guard!, log);

        Assert.Empty(log.Entries);
    }

    private sealed class RecordingAuditLog : IAuditLog
    {
        public List<AuditEntry> Entries { get; } = [];

        public void Write(AuditEntry entry) => Entries.Add(entry);
    }

    [Fact]
    public void TryAcquire_ConsoleMode_ExistingMutexIsAlwaysHeld()
    {
        var name = UniqueName();
        using var other = new Mutex(initiallyOwned: false, name, out _);

        using var guard = SingleInstanceGuard.TryAcquire(name, serviceMode: false, [new SecurityIdentifier(WellKnownSidType.WorldSid, null)]);

        Assert.Null(guard);
    }

    [Fact]
    public void TryAcquire_ConsoleMode_MutexWeCannotOpen_IsHeld()
    {
        var name = UniqueName();
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var security = new MutexSecurity();
        security.AddAccessRule(new MutexAccessRule(system, MutexRights.FullControl, AccessControlType.Allow));
        using var locked = MutexAcl.Create(initiallyOwned: false, name, out _, security);

        using var guard = SingleInstanceGuard.TryAcquire(name, serviceMode: false, [system]);

        Assert.Null(guard);
    }
}
