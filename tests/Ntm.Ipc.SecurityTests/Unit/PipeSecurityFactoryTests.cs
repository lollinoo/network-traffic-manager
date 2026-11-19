using System.Security.AccessControl;
using System.Security.Principal;
using Ntm.Service.Ipc;

namespace Ntm.Ipc.SecurityTests.Unit;

public class PipeSecurityFactoryTests
{
    private const int FullControl = 0x1F01FF;
    private const int ReadWrite = 0x12019B;
    private const int CreateNewInstance = 0x4;
    private const int WriteDac = 0x40000;
    private const int WriteOwner = 0x80000;

    private static readonly SecurityIdentifier ServerSid = new("S-1-5-80-1-2-3-4-5");
    private static readonly SecurityIdentifier Network = new("S-1-5-2");
    private static readonly SecurityIdentifier Anonymous = new("S-1-5-7");
    private static readonly SecurityIdentifier LocalSystem = new("S-1-5-18");
    private static readonly SecurityIdentifier Administrators = new("S-1-5-32-544");
    private static readonly SecurityIdentifier Interactive = new("S-1-5-4");

    private static CommonAce[] Aces(SecurityIdentifier serverSid)
    {
        var descriptor = new RawSecurityDescriptor(PipeSecurityFactory.Create(serverSid).GetSecurityDescriptorBinaryForm(), 0);
        return [.. descriptor.DiscretionaryAcl!.Cast<GenericAce>().Cast<CommonAce>()];
    }

    [Fact]
    public void Create_ServerSid_IsOwner()
    {
        var security = PipeSecurityFactory.Create(ServerSid);

        Assert.Equal(ServerSid, security.GetOwner(typeof(SecurityIdentifier)));
    }

    [Fact]
    public void Create_ServerSid_ExactAcesDeniesFirst()
    {
        var aces = Aces(ServerSid).Select(a => (a.AceType, a.SecurityIdentifier, a.AccessMask)).ToArray();

        Assert.Equal(6, aces.Length);
        Assert.Contains((AceType.AccessDenied, Network, FullControl), aces[..2]);
        Assert.Contains((AceType.AccessDenied, Anonymous, FullControl), aces[..2]);
        Assert.Contains((AceType.AccessAllowed, LocalSystem, FullControl), aces[2..]);
        Assert.Contains((AceType.AccessAllowed, ServerSid, FullControl), aces[2..]);
        Assert.Contains((AceType.AccessAllowed, Administrators, ReadWrite), aces[2..]);
        Assert.Contains((AceType.AccessAllowed, Interactive, ReadWrite), aces[2..]);
    }

    [Fact]
    public void Create_ServerSid_ClientsGetNoCreateNewInstanceOrWriteDacOrWriteOwner()
    {
        var clientAces = Aces(ServerSid).Where(a => a.SecurityIdentifier == Administrators || a.SecurityIdentifier == Interactive).ToArray();

        Assert.Equal(2, clientAces.Length);
        Assert.All(clientAces, a => Assert.Equal(0, a.AccessMask & (CreateNewInstance | WriteDac | WriteOwner)));
    }

    [Fact]
    public void Create_ServerSid_NoEveryoneUsersOrAuthenticatedUsers()
    {
        var sids = Aces(ServerSid).Select(a => a.SecurityIdentifier).ToHashSet();

        Assert.DoesNotContain(new SecurityIdentifier(WellKnownSidType.WorldSid, null), sids);
        Assert.DoesNotContain(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), sids);
        Assert.DoesNotContain(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), sids);
    }

    [Fact]
    public void Create_ServerSidIsLocalSystem_KeepsFullControlAndDenies()
    {
        var aces = Aces(LocalSystem);

        Assert.All(aces.Where(a => a.SecurityIdentifier == LocalSystem), a => Assert.Equal(FullControl, a.AccessMask));
        Assert.Equal(2, aces.Count(a => a.AceType == AceType.AccessDenied));
        Assert.Equal(2, aces.Count(a => a.SecurityIdentifier == Administrators || a.SecurityIdentifier == Interactive));
    }

    [Fact]
    public void Create_Sddl_DeniesNetworkAndAnonymousBeforeAnyAllow()
    {
        var sddl = PipeSecurityFactory.Create(ServerSid).GetSecurityDescriptorSddlForm(AccessControlSections.Access);

        Assert.True(sddl.LastIndexOf("(D;", StringComparison.Ordinal) < sddl.IndexOf("(A;", StringComparison.Ordinal));
        Assert.Contains("(D;;FA;;;NU)", sddl, StringComparison.Ordinal);
        Assert.Contains("(D;;FA;;;AN)", sddl, StringComparison.Ordinal);
    }
}
