using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using Ntm.Windows.Security;

namespace Ntm.Windows.IntegrationTests.Security;

public class AclInspectorTests
{
    private const string PinnedServiceSid = "S-1-5-80-1135194531-3996569926-1080618511-3878239485-1035814149";
    private const string TrustedInstallerSid = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    private const string BaseSddl = "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)";

    private static FileSecurity File(string sddl)
    {
        var sd = new FileSecurity();
        sd.SetSecurityDescriptorSddlForm(sddl);
        return sd;
    }

    private static DirectorySecurity Dir(string sddl)
    {
        var sd = new DirectorySecurity();
        sd.SetSecurityDescriptorSddlForm(sddl);
        return sd;
    }

    [Fact]
    public void FindViolation_TrustedOwnerAndReadOnlyUsers_ReturnsNull()
    {
        Assert.Null(AclInspector.FindViolation(File(BaseSddl), AclInspector.PolicyWriters));
    }

    [Theory]
    [InlineData("(A;;FW;;;BU)")]
    [InlineData("(A;;FA;;;BU)")]
    [InlineData("(A;;GA;;;BU)")]
    [InlineData("(A;;GW;;;BU)")]
    [InlineData("(A;;0x2;;;BU)")]
    [InlineData("(A;;0x10000;;;BU)")]
    [InlineData("(A;;0x40000;;;BU)")]
    [InlineData("(A;;0x80000;;;BU)")]
    [InlineData("(A;;0x100;;;BU)")]
    [InlineData("(A;;0x40;;;BU)")]
    public void FindViolation_UntrustedAllowAceWithWriteRight_ReturnsReason(string extraAce)
    {
        Assert.NotNull(AclInspector.FindViolation(File(BaseSddl + extraAce), AclInspector.PolicyWriters));
    }

    [Fact]
    public void FindViolation_UntrustedOwner_ReturnsReason()
    {
        var sd = File("O:BUG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)");

        Assert.NotNull(AclInspector.FindViolation(sd, AclInspector.PolicyWriters));
    }

    [Fact]
    public void FindViolation_ExtraDenyOnlyAce_ReturnsNull()
    {
        var sd = File(BaseSddl.Replace("(A;;FR;;;BU)", "(D;;FW;;;BU)(A;;FR;;;BU)", StringComparison.Ordinal));

        Assert.Null(AclInspector.FindViolation(sd, AclInspector.PolicyWriters));
    }

    [Fact]
    public void FindViolation_InheritOnlyUsersWriteOnDirectory_ReturnsNull()
    {
        var sd = Dir(BaseSddl + "(A;OICIIO;FW;;;BU)");

        Assert.Null(AclInspector.FindViolation(sd, AclInspector.StateWriters));
    }

    [Fact]
    public void FindViolation_InheritableUsersWriteOnDirectoryAppliedToItself_ReturnsReason()
    {
        var sd = Dir(BaseSddl + "(A;OICI;FW;;;BU)");

        Assert.NotNull(AclInspector.FindViolation(sd, AclInspector.StateWriters));
    }

    [Fact]
    public void FindViolation_WriterOnlyInStateWriters_DependsOnTrustedSet()
    {
        var sd = Dir($"O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;{PinnedServiceSid})");

        Assert.Null(AclInspector.FindViolation(sd, AclInspector.StateWriters));
        Assert.NotNull(AclInspector.FindViolation(sd, AclInspector.PolicyWriters));
    }

    [Fact]
    public void FindViolation_TrustedInstallerOwnerAndAce_ReturnsNull()
    {
        var sd = File($"O:{TrustedInstallerSid}G:SYD:P(A;;FA;;;SY)(A;;FA;;;{TrustedInstallerSid})(A;;FRFX;;;BU)");

        Assert.Null(AclInspector.FindViolation(sd, AclInspector.PolicyWriters));
    }

    [Fact]
    public void PolicyWriters_Always_AreSystemAdministratorsAndTrustedInstaller()
    {
        var expected = new[] { "S-1-5-18", "S-1-5-32-544", TrustedInstallerSid };

        Assert.Equal(expected.Order(StringComparer.Ordinal), AclInspector.PolicyWriters.Select(s => s.Value).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void StateWriters_Always_AddServiceSidToPolicyWriters()
    {
        Assert.Equal(AclInspector.PolicyWriters.Count + 1, AclInspector.StateWriters.Count);
        Assert.True(AclInspector.StateWriters.IsSupersetOf(AclInspector.PolicyWriters));
        Assert.Contains(AclInspector.ServiceSid("NetworkTrafficManager"), AclInspector.StateWriters);
    }

    [Fact]
    public void ServiceSid_NetworkTrafficManager_EqualsPinnedValue()
    {
        // pinned value cross-checked with: sc showsid NetworkTrafficManager
        Assert.Equal(PinnedServiceSid, AclInspector.ServiceSid("NetworkTrafficManager").Value);
    }

    [Fact]
    public void ServiceSid_DifferentCase_ReturnsSameSid()
    {
        Assert.Equal(AclInspector.ServiceSid("NetworkTrafficManager"), AclInspector.ServiceSid("networktrafficmanager"));
    }

    [Fact]
    public void ServiceSid_DifferentName_ReturnsDifferentSid()
    {
        Assert.NotEqual(AclInspector.ServiceSid("NetworkTrafficManager"), AclInspector.ServiceSid("OtherService"));
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Verify_MissingDirectory_ReturnsReason()
    {
        var path = Path.Combine(Path.GetTempPath(), "ntm-acl-" + Guid.NewGuid().ToString("N"));

        Assert.NotNull(SecureDirectory.Verify(path, AclInspector.StateWriters));
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Verify_DirectoryWithUntrustedOwner_ReturnsReason()
    {
        var path = Directory.CreateTempSubdirectory("ntm-acl-").FullName;
        try
        {
            // an empty trusted set means the (current-user or Administrators) owner can never be trusted
            Assert.NotNull(SecureDirectory.Verify(path, new HashSet<SecurityIdentifier>()));
        }
        finally
        {
            Directory.Delete(path);
        }
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Verify_JunctionDirectory_ReturnsReparseReason()
    {
        var root = Directory.CreateTempSubdirectory("ntm-acl-").FullName;
        var target = Directory.CreateDirectory(Path.Combine(root, "target")).FullName;
        var link = Path.Combine(root, "link");
        try
        {
            using (var mklink = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"")
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
            }))
            {
                Assert.NotNull(mklink);
                mklink.StandardOutput.ReadToEnd();
                mklink.WaitForExit();
            }

            Assert.True(Directory.Exists(link));
            var child = Directory.CreateDirectory(Path.Combine(link, "child")).FullName;

            Assert.Contains("reparse", SecureDirectory.Verify(link, AclInspector.StateWriters), StringComparison.OrdinalIgnoreCase);
            Assert.Contains("reparse", SecureDirectory.Verify(child, AclInspector.StateWriters), StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(link))
            {
                Directory.Delete(link); // removes the junction only
            }

            Directory.Delete(root, recursive: true);
        }
    }
}
