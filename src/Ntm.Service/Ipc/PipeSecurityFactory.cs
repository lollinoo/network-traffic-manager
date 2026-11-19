using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Ntm.Service.Ipc;

internal static class PipeSecurityFactory
{
    // Built from SDDL because PipeAccessRule drops SYNCHRONIZE from deny rules, so a deny could never be a full "FA" (0x1F01FF).
    // Order matters: NETWORK and ANONYMOUS denies first, then SYSTEM + server SID FullControl. Administrators and INTERACTIVE get
    // exactly 0x12019b (ReadWrite): no CreateNewInstance, WRITE_DAC or WRITE_OWNER.
    // serverSid = the service process user (S-1-5-18 or the virtual-account SID).
    public static PipeSecurity Create(SecurityIdentifier serverSid)
    {
        ArgumentNullException.ThrowIfNull(serverSid);

        var security = new PipeSecurity();
        security.SetSecurityDescriptorSddlForm(
            $"D:(D;;FA;;;NU)(D;;FA;;;AN)(A;;FA;;;SY)(A;;FA;;;{serverSid.Value})(A;;0x12019b;;;BA)(A;;0x12019b;;;IU)",
            AccessControlSections.Access);
        security.SetOwner(serverSid);
        return security;
    }
}
