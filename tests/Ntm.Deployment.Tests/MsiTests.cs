using System.Diagnostics.CodeAnalysis;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Xml.Linq;
using WixToolset.Dtf.WindowsInstaller;
using Record = WixToolset.Dtf.WindowsInstaller.Record;

namespace Ntm.Deployment.Tests;

// Reads the built MSI tables only (never installs). Set NTM_MSI to installer/bin/Release/NetworkTrafficManager.msi.
public class MsiTests
{
    private const string SkipReason = "NTM_MSI not set; build installer/ first.";

    [Fact]
    public void Service_is_installed_auto_start_with_the_virtual_account_by_default()
    {
        using var db = OpenMsi();

        var service = Assert.Single(Rows(db, "SELECT `Name`, `StartType`, `ServiceType`, `StartName`, `Password` FROM `ServiceInstall`"));
        Assert.Equal("NetworkTrafficManager", service.GetString(1));
        Assert.Equal(2, service.GetInteger(2));
        Assert.Equal(16, service.GetInteger(3));
        Assert.Equal("[SERVICEACCOUNT]", service.GetString(4));
        Assert.True(string.IsNullOrEmpty(service.GetString(5)));
        Assert.Equal(@"NT SERVICE\NetworkTrafficManager", Property(db, "SERVICEACCOUNT"));
    }

    [Fact]
    public void Custom_actions_are_embedded_dlls_only()
    {
        using var db = OpenMsi();

        var actions = Rows(db, "SELECT `Action`, `Type` FROM `CustomAction`");
        Assert.NotEmpty(actions);
        Assert.All(actions, a => Assert.True((a.GetInteger(2) & 0x3F) == 1, a.GetString(1) + " is not an embedded DLL action"));
    }

    [Fact]
    public void Data_folders_get_a_protected_dacl_with_the_service_sid()
    {
        using var db = OpenMsi();
        var serviceSid = ComputeServiceSid("NetworkTrafficManager");
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        const int fullControl = 0x1F01FF;
        var expected = new Dictionary<string, int>
        {
            ["DataDir"] = 0x1200A9,
            ["StateDir"] = 0x1301BF,
            ["LogsDir"] = 0x1301BF,
        };

        var rows = Rows(db, "SELECT `LockObject`, `SDDLText` FROM `MsiLockPermissionsEx`");
        Assert.Equal(expected.Keys.Order(StringComparer.Ordinal), rows.Select(r => r.GetString(1)).Order(StringComparer.Ordinal));
        foreach (var row in rows)
        {
            var descriptor = new RawSecurityDescriptor(row.GetString(2));
            Assert.True(descriptor.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclProtected));
            var aces = descriptor.DiscretionaryAcl!.Cast<CommonAce>().ToDictionary(a => a.SecurityIdentifier.Value, a => a);
            Assert.Equal(
                new[] { system.Value, admins.Value, serviceSid.Value }.Order(StringComparer.Ordinal),
                aces.Keys.Order(StringComparer.Ordinal));
            Assert.All(aces.Values, a => Assert.Equal(AceType.AccessAllowed, a.AceType));
            Assert.Equal(fullControl, aces[system.Value].AccessMask);
            Assert.Equal(fullControl, aces[admins.Value].AccessMask);
            Assert.Equal(expected[row.GetString(1)!], aces[serviceSid.Value].AccessMask);
        }
    }

    [Fact]
    public void Registry_writes_are_limited_to_run_key_and_event_source()
    {
        using var db = OpenMsi();

        var rows = Rows(db, "SELECT `Root`, `Key` FROM `Registry`");
        Assert.NotEmpty(rows);
        Assert.All(rows, r =>
        {
            var key = r.GetString(2)!;
            Assert.Equal(2, r.GetInteger(1));
            Assert.DoesNotContain("Policies", key, StringComparison.OrdinalIgnoreCase);
            Assert.True(
                key.Equals(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", StringComparison.OrdinalIgnoreCase)
                || key.StartsWith(@"SYSTEM\CurrentControlSet\Services\EventLog\Application\NetworkTrafficManager", StringComparison.OrdinalIgnoreCase),
                "unexpected registry key " + key);
        });
        Assert.Contains(rows, r => r.GetString(2)!.EndsWith(@"CurrentVersion\Run", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(rows, r => r.GetString(2)!.EndsWith(@"EventLog\Application\NetworkTrafficManager", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Package_is_per_machine_x64_with_major_upgrade()
    {
        using var db = OpenMsi();

        Assert.Equal("1", Property(db, "ALLUSERS"));
        Assert.Null(Property(db, "MSIINSTALLPERUSER"));
        Assert.NotEmpty(Rows(db, "SELECT `UpgradeCode` FROM `Upgrade`"));
        Assert.StartsWith("x64;", db.SummaryInfo.Template, StringComparison.Ordinal);
    }

    [Fact]
    public void No_debug_symbols_or_policy_file_are_shipped()
    {
        using var db = OpenMsi();

        var files = Rows(db, "SELECT `FileName` FROM `File`")
            .Select(r => r.GetString(1)!.Split('|')[^1])
            .ToList();
        Assert.Contains("NetworkTrafficManager.Service.exe", files);
        Assert.Contains("NetworkTrafficManager.UI.exe", files);
        Assert.Contains("ntm.exe", files);
        Assert.Contains("System.Diagnostics.EventLog.Messages.dll", files);
        Assert.DoesNotContain(files, f => f.EndsWith(".pdb", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(files, f => f.Equals("policy.json", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Product_version_is_the_repository_version()
    {
        // Directory.Build.props is the single source: agent, CLI and MSI must report the same version, and a new build must carry
        // a new version or MajorUpgrade treats it as a second product instead of an upgrade.
        using var db = OpenMsi();

        Assert.Equal(RepositoryVersion(), Property(db, "ProductVersion"));
    }

    [Fact]
    public void Wixproj_takes_its_default_version_from_the_repository()
    {
        // Static guard for builds without NTM_MSI: no hand-copied version literal that can drift from Directory.Build.props.
        var wixproj = XDocument.Load(RepoPaths.Combine("installer", "Ntm.Installer.wixproj"));

        var productVersion = Assert.Single(wixproj.Descendants("ProductVersion"));
        Assert.Equal("$(Version)", productVersion.Value);
        Assert.Equal("'$(ProductVersion)' == ''", (string?)productVersion.Attribute("Condition"));
    }

    [Fact]
    public void No_elevation_properties()
    {
        using var db = OpenMsi();

        var names = Rows(db, "SELECT `Property` FROM `Property`").Select(r => r.GetString(1)!).ToList();
        foreach (var forbidden in new[] { "AlwaysInstallElevated", "MSIUSEREALADMINDETECTION", "Privileged", "EnableUserControl" })
        {
            Assert.DoesNotContain(names, n => n.Equals(forbidden, StringComparison.OrdinalIgnoreCase));
        }
    }

    // The Windows ServiceSid algorithm: SHA1 of the upper-case UTF-16LE name as five little-endian uint32 sub-authorities.
    [SuppressMessage("Security", "CA5350:Do Not Use Weak Cryptographic Algorithms", Justification = "SHA1 is what Windows itself uses to derive a service SID; no security decision is made here.")]
    private static SecurityIdentifier ComputeServiceSid(string serviceName)
    {
        var hash = SHA1.HashData(Encoding.Unicode.GetBytes(serviceName.ToUpperInvariant()));
        var subAuthorities = Enumerable.Range(0, 5).Select(i => BitConverter.ToUInt32(hash, i * 4));
        return new SecurityIdentifier("S-1-5-80-" + string.Join('-', subAuthorities));
    }

    private static string RepositoryVersion()
    {
        var props = XDocument.Load(RepoPaths.Combine("Directory.Build.props"));
        return Assert.Single(props.Descendants("Version")).Value;
    }

    private static Database OpenMsi()
    {
        var path = Environment.GetEnvironmentVariable("NTM_MSI");
        Assert.SkipWhen(string.IsNullOrWhiteSpace(path), SkipReason);
        return new Database(path!, DatabaseOpenMode.ReadOnly);
    }

    private static string? Property(Database db, string name) =>
        Rows(db, "SELECT `Value` FROM `Property` WHERE `Property` = '" + name + "'").SingleOrDefault()?.GetString(1);

    private static List<Record> Rows(Database db, string sql)
    {
        using var view = db.OpenView(sql);
        view.Execute();
        return [.. view];
    }
}
