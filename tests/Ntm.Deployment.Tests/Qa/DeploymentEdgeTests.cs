using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using WixToolset.Dtf.WindowsInstaller;
using Record = WixToolset.Dtf.WindowsInstaller.Record;

namespace Ntm.Deployment.Tests.Qa;

// Edge cases for the deployment artefacts (SPEC 14, T18, T20, D2): Package.wxs is checked statically (always runs),
// the built MSI is only read through its tables (never installed) and skipped with a clear message when it is not built.
// Set NTM_MSI, or build installer/ so that installer/bin/Release/NetworkTrafficManager.msi exists.
public static partial class DeploymentEdgeTests
{
    private const string ProductKey = @"SOFTWARE\Policies\CompanyX\NetworkTrafficManager";
    private const string ServiceName = "NetworkTrafficManager";
    private const string NoMsiReason = "NetworkTrafficManager.msi not built (set NTM_MSI or build installer/); MSI table checks skipped.";

    private static readonly XNamespace W = "http://wixtoolset.org/schemas/v4/wxs";
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions";

    private static readonly string[] ForbiddenAceSids =
    [
        "S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-32-546", "S-1-5-4", "S-1-5-2", "S-1-5-7", "S-1-5-32-547", "S-1-5-32-558",
    ];

    public static TheoryData<string> Cultures => new() { "en-US", "it-IT" };

    // ------------------------------------------------------------------ Package.wxs (static)

    [Fact]
    public static void Wxs_service_account_defaults_to_virtual_account_without_password_or_arguments()
    {
        var wxs = LoadWxs();

        var property = Assert.Single(wxs.Descendants(W + "Property"), p => (string?)p.Attribute("Id") == "SERVICEACCOUNT");
        Assert.Equal(@"NT SERVICE\NetworkTrafficManager", (string?)property.Attribute("Value"));
        var service = Assert.Single(wxs.Descendants(W + "ServiceInstall"));
        Assert.Equal("[SERVICEACCOUNT]", (string?)service.Attribute("Account"));
        Assert.Null(service.Attribute("Password"));
        Assert.Null(service.Attribute("Arguments"));
        Assert.Equal("auto", (string?)service.Attribute("Start"));
        Assert.Equal("ownProcess", (string?)service.Attribute("Type"));
        Assert.Equal(ServiceName, (string?)service.Attribute("Name"));
    }

    [Fact]
    public static void Wxs_service_account_is_never_hardcoded_to_a_privileged_account()
    {
        var text = File.ReadAllText(RepoPaths.Combine("installer", "Package.wxs"));

        Assert.DoesNotMatch(@"Account\s*=\s*""(?!\[SERVICEACCOUNT\])", text);
        Assert.DoesNotMatch(@"StartName", text);
        Assert.DoesNotMatch(@"Value\s*=\s*""LocalSystem""", text);
    }

    [Fact]
    public static void Wxs_has_no_custom_actions_binaries_scripts_or_elevation_switches()
    {
        var wxs = LoadWxs();
        var text = File.ReadAllText(RepoPaths.Combine("installer", "Package.wxs"));

        var forbiddenElements = new[] { "CustomAction", "Binary", "BinaryRef", "ScriptFile", "SetProperty", "SetDirectory", "Custom", "ExePackage", "Launch", "Condition", "QtExec", "CloseApplication" };
        Assert.DoesNotContain(wxs.Descendants(), e => forbiddenElements.Contains(e.Name.LocalName, StringComparer.Ordinal));
        foreach (var word in new[] { "AlwaysInstallElevated", "powershell", "cmd.exe", "wscript", "cscript", "mshta", "rundll32", "InstallPrivileges", "Impersonate=\"no\"", ".ps1", ".vbs", ".bat" })
        {
            Assert.DoesNotContain(word, text, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public static void Wxs_run_entry_is_hklm_quoted_and_starts_the_ui_without_elevation()
    {
        var wxs = LoadWxs();

        var run = Assert.Single(wxs.Descendants(W + "RegistryValue"), r => ((string?)r.Attribute("Key"))!.EndsWith(@"CurrentVersion\Run", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("HKLM", (string?)run.Attribute("Root"));
        Assert.Equal(ServiceName, (string?)run.Attribute("Name"));
        var value = (string)run.Attribute("Value")!;
        Assert.Matches(@"^""\[INSTALLFOLDER\]NetworkTrafficManager\.UI\.exe"" --tray$", value);
        Assert.DoesNotContain("runas", value, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("elevate", value, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("UiComponent", (string?)run.Parent!.Attribute("Id"));
        // The UI component carries only the UI exe and its Run value: no service, no ACL, no event source.
        Assert.DoesNotContain(run.Parent.Descendants(), e => e.Name.LocalName is "ServiceInstall" or "ServiceControl" or "EventSource" or "PermissionEx");
    }

    [Fact]
    public static void Wxs_registry_writes_never_touch_policies_or_the_current_user_hive()
    {
        var wxs = LoadWxs();

        var values = wxs.Descendants().Where(e => e.Name.LocalName is "RegistryValue" or "RegistryKey" or "Registry").ToList();
        Assert.NotEmpty(values);
        Assert.All(values, v => Assert.NotEqual("HKCU", (string?)v.Attribute("Root")));
        Assert.All(values, v => Assert.DoesNotContain("Policies", (string?)v.Attribute("Key") ?? string.Empty, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(wxs.Descendants().Attributes(), a => a.Value is "KillSwitch" or "MaxMode");
    }

    [Fact]
    public static void Wxs_programdata_sddl_is_protected_admin_only_and_service_sid_cannot_change_permissions()
    {
        var wxs = LoadWxs();

        var permissions = wxs.Descendants().Where(e => e.Name.LocalName.Contains("Permission", StringComparison.Ordinal)).ToList();
        Assert.Equal(3, permissions.Count);
        // PermissionEx in the core namespace takes an SDDL string verbatim; util:Permission would merge ACEs into the inherited DACL.
        Assert.All(permissions, p =>
        {
            Assert.Equal(W + "PermissionEx", p.Name);
            Assert.NotNull(p.Attribute("Sddl"));
            Assert.Equal("CreateFolder", p.Parent!.Name.LocalName);
        });
        var byDirectory = permissions.ToDictionary(
            p => (string)p.Parent!.Parent!.Attribute("Directory")!,
            p => (string)p.Attribute("Sddl")!);
        Assert.Equal(["DataDir", "LogsDir", "StateDir"], byDirectory.Keys.Order(StringComparer.Ordinal));
        foreach (var (directory, sddl) in byDirectory)
        {
            AssertHardenedSddl(directory, sddl, writable: directory != "DataDir");
            Assert.Matches(@"^S-1-5-80(-\d{1,10}){5}$", ServiceAce(sddl).SecurityIdentifier.Value);
        }
    }

    [Fact]
    public static void Wxs_comment_states_the_state_and_logs_mask_honestly_delete_for_retention_but_no_delete_child()
    {
        var text = File.ReadAllText(RepoPaths.Combine("installer", "Package.wxs"));

        // ARCHITECTURE 5.8 pins 0x1301bf: modify plus DELETE (the service deletes aged log files), without DELETE_CHILD.
        foreach (var directory in new[] { "StateDir", "LogsDir" })
        {
            var sddl = (string)LoadWxs().Descendants(W + "PermissionEx").Single(p => (string?)p.Parent!.Parent!.Attribute("Directory") == directory).Attribute("Sddl")!;
            var mask = ServiceAce(sddl).AccessMask;
            Assert.NotEqual(0, mask & 0x10000);
            Assert.Equal(0, mask & 0x40);
        }

        Assert.DoesNotContain("modify-without-delete", text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("DELETE_CHILD", text, StringComparison.Ordinal);
    }

    [Fact]
    public static void Wxs_create_folder_components_have_distinct_valid_guids_and_nothing_removes_state()
    {
        var wxs = LoadWxs();

        var folderComponents = wxs.Descendants(W + "Component").Where(c => c.Element(W + "CreateFolder") is not null).ToList();
        Assert.Equal(3, folderComponents.Count);
        var guids = folderComponents.Select(c => (string?)c.Attribute("Guid")).ToList();
        Assert.All(guids, g => Assert.True(Guid.TryParse(g, out var parsed) && parsed != Guid.Empty, "invalid component guid " + g));
        Assert.Equal(guids.Count, guids.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        // T20: the journal and logs survive upgrade and uninstall, so no component may delete them.
        Assert.DoesNotContain(wxs.Descendants(), e => e.Name.LocalName is "RemoveFile" or "RemoveFolder" or "RemoveFolderEx" or "RemoveRegistryKey");
        Assert.DoesNotContain(wxs.Descendants(W + "File"), f => ((string?)f.Attribute("Source") ?? string.Empty).Contains("policy.json", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public static void Wxs_event_source_is_registered_by_the_service_component_and_matches_the_audit_sink()
    {
        var wxs = LoadWxs();

        var source = Assert.Single(wxs.Descendants(), e => e.Name.LocalName == "EventSource");
        Assert.Equal(ServiceName, (string?)source.Attribute("Name"));
        Assert.Equal("Application", (string?)source.Attribute("Log"));
        Assert.StartsWith("[INSTALLFOLDER]", (string)source.Attribute("EventMessageFile")!, StringComparison.Ordinal);
        Assert.Equal("ServiceComponent", (string?)source.Parent!.Attribute("Id"));
        // The service only writes to a source the MSI registered, so both names must be the same literal.
        var sink = File.ReadAllText(RepoPaths.Combine("src", "Ntm.Service", "Audit", "EventLogSink.cs"));
        Assert.Contains("SourceName = \"" + ServiceName + "\"", sink, StringComparison.Ordinal);
        Assert.Contains(@"EventLog\Application\" + ServiceName + "\"", sink, StringComparison.Ordinal);
    }

    [Fact]
    public static void Wxs_major_upgrade_blocks_downgrades_and_keeps_a_stable_upgrade_code()
    {
        var wxs = LoadWxs();

        var package = Assert.Single(wxs.Descendants(W + "Package"));
        Assert.True(Guid.TryParse((string?)package.Attribute("UpgradeCode"), out var upgradeCode) && upgradeCode != Guid.Empty);
        Assert.Equal("perMachine", (string?)package.Attribute("Scope"));
        Assert.Equal("$(ProductVersion)", (string?)package.Attribute("Version"));
        var upgrade = Assert.Single(wxs.Descendants(W + "MajorUpgrade"));
        Assert.False(string.IsNullOrWhiteSpace((string?)upgrade.Attribute("DowngradeErrorMessage")));
        Assert.Null(upgrade.Attribute("AllowDowngrades"));
        Assert.Null(upgrade.Attribute("AllowSameVersionUpgrades"));
        Assert.Null(upgrade.Attribute("Disallow"));
        Assert.Null(upgrade.Attribute("Schedule"));
    }

    [Fact]
    public static void Wxs_service_control_stops_for_upgrade_removes_on_uninstall_and_recovers_from_crashes_without_touching_the_scm_dacl()
    {
        var wxs = LoadWxs();

        var control = Assert.Single(wxs.Descendants(W + "ServiceControl"));
        Assert.Equal(ServiceName, (string?)control.Attribute("Name"));
        Assert.Equal("install", (string?)control.Attribute("Start"));
        Assert.Equal("both", (string?)control.Attribute("Stop"));
        Assert.Equal("uninstall", (string?)control.Attribute("Remove"));
        Assert.Equal("yes", (string?)control.Attribute("Wait"));
        var config = Assert.Single(wxs.Descendants(), e => e.Name.LocalName == "ServiceConfig");
        Assert.Equal("restart", (string?)config.Attribute("FirstFailureActionType"));
        Assert.Equal("restart", (string?)config.Attribute("SecondFailureActionType"));
        Assert.Equal("none", (string?)config.Attribute("ThirdFailureActionType"));
        Assert.DoesNotContain(wxs.Descendants(), e => e.Name.LocalName is "ServiceSecurity" or "ServiceDependency");
    }

    // ------------------------------------------------------------------ MSI tables (read only)

    [Fact]
    public static void Msi_service_image_path_is_the_bare_program_files_exe_with_no_arguments()
    {
        using var db = OpenMsi();

        var service = Assert.Single(Rows(db, "SELECT `Component_`, `Arguments`, `ErrorControl`, `StartName`, `Password`, `Dependencies`, `LoadOrderGroup` FROM `ServiceInstall`"));
        // Windows Installer builds ImagePath from the component key path and quotes it; an Arguments tail would sit outside the quotes.
        Assert.True(string.IsNullOrEmpty(service.GetString(2)), "Arguments must stay empty so ImagePath is exactly the quoted exe");
        Assert.Equal(1, service.GetInteger(3) & 0x7FFF);
        Assert.NotEqual(0, service.GetInteger(3) & 0x8000);
        Assert.Equal("[SERVICEACCOUNT]", service.GetString(4));
        Assert.True(string.IsNullOrEmpty(service.GetString(5)));
        Assert.True(string.IsNullOrEmpty(service.GetString(6)));
        Assert.True(string.IsNullOrEmpty(service.GetString(7)));

        var component = Assert.Single(Rows(db, "SELECT `Directory_`, `Attributes`, `KeyPath` FROM `Component` WHERE `Component` = '" + service.GetString(1) + "'"));
        Assert.NotEqual(0, component.GetInteger(2) & 256);
        var keyFile = Assert.Single(Rows(db, "SELECT `FileName` FROM `File` WHERE `File` = '" + component.GetString(3) + "'"));
        Assert.EndsWith("NetworkTrafficManager.Service.exe", keyFile.GetString(1), StringComparison.Ordinal);
        Assert.Contains("ProgramFiles64Folder", DirectoryChain(db, component.GetString(1)!));
        Assert.DoesNotContain("CommonAppDataFolder", DirectoryChain(db, component.GetString(1)!));
    }

    [Fact]
    public static void Msi_service_control_starts_on_install_stops_on_install_and_uninstall_and_deletes_on_uninstall()
    {
        using var db = OpenMsi();

        var row = Assert.Single(Rows(db, "SELECT `Name`, `Event`, `Wait` FROM `ServiceControl`"));
        var events = row.GetInteger(2);
        Assert.Equal(ServiceName, row.GetString(1));
        Assert.NotEqual(0, events & 0x01); // start on install
        Assert.NotEqual(0, events & 0x02); // stop on install (an upgrade replaces a stopped service)
        Assert.NotEqual(0, events & 0x20); // stop on uninstall
        Assert.NotEqual(0, events & 0x80); // delete on uninstall
        Assert.Equal(0, events & 0x40);    // never start on uninstall
        Assert.Equal(1, row.GetInteger(3));
    }

    [Fact]
    public static void Msi_has_no_script_or_exe_custom_actions_and_only_service_config_runs_without_impersonation()
    {
        using var db = OpenMsi();

        var actions = Rows(db, "SELECT `Action`, `Type`, `Source`, `Target` FROM `CustomAction`");
        var binaries = Rows(db, "SELECT `Name` FROM `Binary`").Select(r => r.GetString(1)!).ToList();
        Assert.All(actions, a =>
        {
            var type = a.GetInteger(2);
            Assert.True((type & 0x3F) == 1, a.GetString(1) + " is not a DLL-from-Binary action (type " + type + ")");
            Assert.Contains(a.GetString(3), binaries);
            Assert.Matches("^Wix4UtilCA_X64$", a.GetString(3)!);
            Assert.Matches("^(Sched|Exec|Rollback)ServiceConfig$", a.GetString(4)!);
            // Elevated (no-impersonate, deferred) actions are restricted to the WiX service-configuration DLL entry points.
            if ((type & 0x800) != 0)
            {
                Assert.Matches("^(Exec|Rollback)ServiceConfig$", a.GetString(4)!);
            }
        });
        Assert.Equal(["Wix4UtilCA_X64"], binaries);
    }

    [Fact]
    public static void Msi_ships_no_script_files_and_installs_nothing_outside_program_files()
    {
        using var db = OpenMsi();

        var rows = Rows(db, "SELECT `File`.`FileName`, `Component`.`Directory_` FROM `File`, `Component` WHERE `File`.`Component_` = `Component`.`Component`");
        Assert.NotEmpty(rows);
        var scriptExtensions = new[] { ".ps1", ".psm1", ".vbs", ".js", ".bat", ".cmd", ".wsf", ".hta", ".reg", ".mst", ".msp" };
        foreach (var row in rows)
        {
            var name = row.GetString(1)!.Split('|')[^1];
            Assert.DoesNotContain(scriptExtensions, e => name.EndsWith(e, StringComparison.OrdinalIgnoreCase));
            var chain = DirectoryChain(db, row.GetString(2)!);
            Assert.Contains("ProgramFiles64Folder", chain);
            Assert.DoesNotContain("CommonAppDataFolder", chain);
        }
    }

    [Fact]
    public static void Msi_registry_has_exactly_the_run_value_and_event_source_values_and_no_policy_values()
    {
        using var db = OpenMsi();

        var rows = Rows(db, "SELECT `Root`, `Key`, `Name`, `Value`, `Component_` FROM `Registry`");
        Assert.Equal(
            ["EventMessageFile@ServiceComponent", "NetworkTrafficManager@UiComponent", "TypesSupported@ServiceComponent"],
            rows.Select(r => r.GetString(3) + "@" + r.GetString(5)).Order(StringComparer.Ordinal));
        Assert.DoesNotContain(rows, r => r.GetString(3) is "KillSwitch" or "MaxMode");
        Assert.DoesNotContain(rows, r => (r.GetString(2) ?? string.Empty).Contains(@"\Policies", StringComparison.OrdinalIgnoreCase));

        var run = Assert.Single(rows, r => r.GetString(3) == ServiceName);
        Assert.Equal(2, run.GetInteger(1));
        Assert.Matches(@"^""\[INSTALLFOLDER\]NetworkTrafficManager\.UI\.exe"" --tray$", run.GetString(4)!);

        var eventMessage = Assert.Single(rows, r => r.GetString(3) == "EventMessageFile");
        Assert.StartsWith("#%[INSTALLFOLDER]", eventMessage.GetString(4), StringComparison.Ordinal);
        Assert.Equal("#7", Assert.Single(rows, r => r.GetString(3) == "TypesSupported").GetString(4));
    }

    [Fact]
    public static void Msi_run_component_installs_the_ui_exe_under_program_files()
    {
        using var db = OpenMsi();

        var component = Assert.Single(Rows(db, "SELECT `Directory_`, `KeyPath` FROM `Component` WHERE `Component` = 'UiComponent'"));
        var file = Assert.Single(Rows(db, "SELECT `FileName` FROM `File` WHERE `File` = '" + component.GetString(2) + "'"));
        Assert.EndsWith("NetworkTrafficManager.UI.exe", file.GetString(1), StringComparison.Ordinal);
        Assert.Contains("ProgramFiles64Folder", DirectoryChain(db, component.GetString(1)!));
    }

    [Fact]
    public static void Msi_acls_are_hardened_for_every_folder_and_match_package_wxs()
    {
        using var db = OpenMsi();
        var wxsSddls = LoadWxs().Descendants(W + "PermissionEx")
            .ToDictionary(p => (string)p.Parent!.Parent!.Attribute("Directory")!, p => (string)p.Attribute("Sddl")!);

        var rows = Rows(db, "SELECT `LockObject`, `Table`, `SDDLText` FROM `MsiLockPermissionsEx`");
        Assert.Equal(3, rows.Count);
        foreach (var row in rows)
        {
            Assert.Equal("CreateFolder", row.GetString(2));
            var directory = row.GetString(1)!;
            AssertHardenedSddl(directory, row.GetString(3)!, writable: directory != "DataDir");
            // A stale MSI (built before the last wxs change) would silently test old artefacts.
            Assert.Equal(wxsSddls[directory], row.GetString(3));
        }

        var logsRow = Assert.Single(rows, r => r.GetString(1) == "LogsDir");
        var stateRow = Assert.Single(rows, r => r.GetString(1) == "StateDir");
        Assert.Equal(ServiceAce(logsRow.GetString(3)!).AccessMask, ServiceAce(stateRow.GetString(3)!).AccessMask);
        Assert.False(db.Tables.Contains("LockPermissions") && Rows(db, "SELECT `LockObject` FROM `LockPermissions`").Count > 0, "legacy LockPermissions would merge ACEs");
    }

    [Fact]
    public static void Msi_major_upgrade_detects_older_and_newer_versions_and_removes_before_install_finalize()
    {
        using var db = OpenMsi();

        var upgrade = Rows(db, "SELECT `UpgradeCode`, `VersionMin`, `VersionMax`, `Attributes`, `ActionProperty` FROM `Upgrade`");
        Assert.Equal(2, upgrade.Count);
        Assert.All(upgrade, u => Assert.Equal("{3BA44893-07AE-4A76-929D-F3D6882A2BBF}", u.GetString(1), ignoreCase: true));
        var older = Assert.Single(upgrade, u => u.GetString(5) == "WIX_UPGRADE_DETECTED");
        var newer = Assert.Single(upgrade, u => u.GetString(5) == "WIX_DOWNGRADE_DETECTED");
        Assert.Equal(0, older.GetInteger(4) & 2);    // not OnlyDetect: older products are removed
        Assert.NotEqual(0, older.GetInteger(4) & 1);
        Assert.NotEqual(0, newer.GetInteger(4) & 2); // OnlyDetect: a newer product blocks the install
        var condition = Assert.Single(Rows(db, "SELECT `Condition`, `Description` FROM `LaunchCondition`"));
        Assert.Equal("NOT WIX_DOWNGRADE_DETECTED", condition.GetString(1));
        Assert.False(string.IsNullOrWhiteSpace(condition.GetString(2)));

        var sequence = Rows(db, "SELECT `Action`, `Sequence` FROM `InstallExecuteSequence`").ToDictionary(r => r.GetString(1)!, r => r.GetInteger(2));
        Assert.True(sequence["FindRelatedProducts"] < sequence["LaunchConditions"]);
        Assert.True(sequence["RemoveExistingProducts"] > sequence["InstallValidate"]);
        Assert.True(sequence["RemoveExistingProducts"] < sequence["InstallFinalize"]);
    }

    [Fact]
    public static void Msi_never_removes_data_state_or_logs_and_creates_them_with_distinct_empty_components()
    {
        using var db = OpenMsi();

        // T20: uninstall and upgrade must leave the journal, logs and policy.json in place.
        Assert.False(db.Tables.Contains("RemoveFile") && Rows(db, "SELECT `FileKey` FROM `RemoveFile`").Count > 0, "RemoveFile rows would delete ProgramData content");
        Assert.False(db.Tables.Contains("Environment") && Rows(db, "SELECT `Environment` FROM `Environment`").Count > 0);
        Assert.False(db.Tables.Contains("Shortcut") && Rows(db, "SELECT `Shortcut` FROM `Shortcut`").Count > 0);
        var folders = Rows(db, "SELECT `Directory_`, `Component_` FROM `CreateFolder`");
        Assert.Equal(["DataDir", "LogsDir", "StateDir"], folders.Select(r => r.GetString(1)!).Order(StringComparer.Ordinal));
        Assert.Equal(3, folders.Select(r => r.GetString(2)).Distinct(StringComparer.Ordinal).Count());
        foreach (var folder in folders)
        {
            Assert.Empty(Rows(db, "SELECT `File` FROM `File` WHERE `Component_` = '" + folder.GetString(2) + "'"));
            Assert.Empty(Rows(db, "SELECT `Registry` FROM `Registry` WHERE `Component_` = '" + folder.GetString(2) + "'"));
        }
    }

    [Fact]
    public static void Msi_properties_do_not_enable_elevation_or_carry_a_service_password()
    {
        using var db = OpenMsi();

        var properties = Rows(db, "SELECT `Property`, `Value` FROM `Property`").ToDictionary(r => r.GetString(1)!, r => r.GetString(2), StringComparer.OrdinalIgnoreCase);
        Assert.Equal("1", properties["ALLUSERS"]);
        Assert.Equal(@"NT SERVICE\NetworkTrafficManager", properties["SERVICEACCOUNT"]);
        Assert.DoesNotContain(properties.Keys, k => k.Contains("Elevated", StringComparison.OrdinalIgnoreCase) || k.Contains("Password", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("CompanyX", properties["Manufacturer"]);
        Assert.Matches(@"^\d+\.\d+\.\d+(\.\d+)?$", properties["ProductVersion"]!);
    }

    // ------------------------------------------------------------------ ADMX / ADML

    [Fact]
    public static void Admx_every_policy_key_is_the_product_key_machine_scoped_with_resolving_references()
    {
        var admx = LoadAdmx();

        Assert.All(admx.Descendants(Ns + "policy"), p =>
        {
            Assert.Equal(ProductKey, (string?)p.Attribute("key"));
            Assert.Equal("Machine", (string?)p.Attribute("class"));
        });
        Assert.DoesNotContain(admx.Descendants().Attributes("key"), a => a.Value != ProductKey);
        Assert.DoesNotContain(admx.Descendants(Ns + "policy").Descendants(), e => e.Name.LocalName is "listBox" or "multiText" or "text" or "longDecimal" or "list");
        Assert.Empty(admx.Descendants(Ns + "using"));

        var categories = admx.Descendants(Ns + "category").Select(c => (string)c.Attribute("name")!).ToHashSet(StringComparer.Ordinal);
        Assert.All(admx.Descendants(Ns + "parentCategory"), p => Assert.Contains((string)p.Attribute("ref")!, categories));
        var supported = admx.Descendants(Ns + "definition").Select(d => (string)d.Attribute("name")!).ToHashSet(StringComparer.Ordinal);
        Assert.All(admx.Descendants(Ns + "supportedOn").Where(s => s.Attribute("ref") is not null), s => Assert.Contains((string)s.Attribute("ref")!, supported));
    }

    [Fact]
    public static void Admx_max_mode_values_match_the_policy_schema_and_default_to_the_safe_mode()
    {
        var admx = LoadAdmx();
        using var schema = JsonDocument.Parse(File.ReadAllText(RepoPaths.Combine("policies", "ntm-policy.schema.json")));
        var schemaModes = schema.RootElement.GetProperty("properties").GetProperty("mode").GetProperty("enum").EnumerateArray().Select(e => e.GetString()!).ToList();

        var maxMode = Assert.Single(admx.Descendants(Ns + "policy"), p => (string?)p.Attribute("name") == "MaxMode");
        var values = maxMode.Descendants(Ns + "item").Select(i => i.Element(Ns + "value")!.Element(Ns + "string")!.Value).ToList();
        Assert.Equal(schemaModes.Order(StringComparer.Ordinal), values.Order(StringComparer.Ordinal));
        // dropdown defaultItem="0" in every culture must point at DiagnosticsOnly: the first enum item.
        Assert.Equal("DiagnosticsOnly", values[0]);
        Assert.Equal("true", (string?)maxMode.Descendants(Ns + "enum").Single().Attribute("required"));
        foreach (var culture in new[] { "en-US", "it-IT" })
        {
            var dropdown = Assert.Single(LoadAdml(culture).Descendants(Ns + "dropdownList"));
            Assert.Equal("0", (string?)dropdown.Attribute("defaultItem"));
            Assert.Equal("MaxMode", (string?)dropdown.Attribute("refId"));
        }
    }

    [Fact]
    public static void Admx_kill_switch_is_a_plain_checkbox_policy_without_elements_or_presentation()
    {
        var admx = LoadAdmx();

        var kill = Assert.Single(admx.Descendants(Ns + "policy"), p => (string?)p.Attribute("name") == "KillSwitch");
        Assert.Null(kill.Attribute("presentation"));
        Assert.Null(kill.Element(Ns + "elements"));
        Assert.Equal("KillSwitch", (string?)kill.Attribute("valueName"));
        Assert.Equal("1", (string?)kill.Element(Ns + "enabledValue")!.Element(Ns + "decimal")!.Attribute("value"));
        Assert.Equal("0", (string?)kill.Element(Ns + "disabledValue")!.Element(Ns + "decimal")!.Attribute("value"));
        Assert.DoesNotContain(admx.Descendants(Ns + "policy"), p => p.Attribute("valueName") is null && p.Element(Ns + "elements") is null);
    }

    [Theory]
    [MemberData(nameof(Cultures))]
    public static void Adml_has_no_mojibake_or_padded_strings_and_explain_text_states_the_safe_default(string culture)
    {
        var path = RepoPaths.Combine("policies", "admx", culture, "CompanyX.NetworkTrafficManager.adml");
        var adml = XDocument.Load(path);
        var admxText = LoadAdmx().ToString();

        var text = File.ReadAllText(path, System.Text.Encoding.UTF8);
        Assert.DoesNotContain('�', text);
        Assert.DoesNotContain("Ã", text, StringComparison.Ordinal);
        Assert.DoesNotContain("â€", text, StringComparison.Ordinal);

        var strings = adml.Descendants(Ns + "string").ToDictionary(s => (string)s.Attribute("id")!, s => s.Value, StringComparer.Ordinal);
        Assert.All(strings, kv => Assert.Equal(kv.Value.Trim(), kv.Value));
        Assert.All(strings, kv => Assert.False(kv.Value.Any(char.IsControl), kv.Key + " contains control characters"));
        Assert.Contains("DiagnosticsOnly", strings["MaxMode_Explain"], StringComparison.Ordinal);
        Assert.Contains("ApprovedRoutes", strings["MaxMode_Explain"], StringComparison.Ordinal);
        Assert.Contains("G0", strings["Mode_ApprovedRoutes"], StringComparison.Ordinal);
        Assert.Contains("Ivanti", strings["KillSwitch_Explain"], StringComparison.Ordinal);
        Assert.Contains("policy.json", strings["KillSwitch_Explain"], StringComparison.Ordinal);
        // The ADMX never embeds display text: only $(string.*) / $(presentation.*) references.
        Assert.DoesNotMatch(@"displayName=""(?!\$\(string\.)", admxText);
        Assert.DoesNotMatch(@"explainText=""(?!\$\(string\.)", admxText);
        Assert.DoesNotMatch(@"presentation=""(?!\$\(presentation\.)", admxText);
    }

    [Fact]
    public static void Adml_italian_is_translated_not_a_copy_of_english_and_presentations_match()
    {
        var english = LoadAdml("en-US");
        var italian = LoadAdml("it-IT");

        var en = english.Descendants(Ns + "string").ToDictionary(s => (string)s.Attribute("id")!, s => s.Value, StringComparer.Ordinal);
        var it = italian.Descendants(Ns + "string").ToDictionary(s => (string)s.Attribute("id")!, s => s.Value, StringComparer.Ordinal);
        foreach (var id in new[] { "KillSwitch", "KillSwitch_Explain", "MaxMode", "MaxMode_Explain", "Mode_DiagnosticsOnly", "Mode_ApprovedRoutes" })
        {
            Assert.NotEqual(en[id], it[id]);
        }

        Assert.Equal(
            english.Descendants(Ns + "presentation").Select(p => (string)p.Attribute("id")!).Order(StringComparer.Ordinal),
            italian.Descendants(Ns + "presentation").Select(p => (string)p.Attribute("id")!).Order(StringComparer.Ordinal));
        Assert.Equal(
            english.Descendants(Ns + "dropdownList").Select(d => (string)d.Attribute("refId")! + (string)d.Attribute("defaultItem")!),
            italian.Descendants(Ns + "dropdownList").Select(d => (string)d.Attribute("refId")! + (string)d.Attribute("defaultItem")!));
        Assert.Equal(
            ["en-US", "it-IT"],
            Directory.GetDirectories(RepoPaths.Combine("policies", "admx")).Select(d => Path.GetFileName(d)).Order(StringComparer.Ordinal));
        Assert.Equal(
            ["CompanyX.NetworkTrafficManager.adml"],
            Directory.GetFiles(RepoPaths.Combine("policies", "admx", "it-IT")).Select(f => Path.GetFileName(f)));
    }

    // ------------------------------------------------------------------ Reference configs

    [Fact]
    public static void Edge_example_has_only_the_three_proxy_keys_and_an_unresolvable_host_with_a_valid_port()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(RepoPaths.Combine("policies", "edge", "edge-proxysettings.example.json")));
        var root = doc.RootElement;

        Assert.Equal(["ProxyBypassList", "ProxyMode", "ProxyServer"], root.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
        var server = root.GetProperty("ProxyServer").GetString()!;
        Assert.DoesNotContain("@", server, StringComparison.Ordinal);
        Assert.DoesNotContain("://", server, StringComparison.Ordinal);
        Assert.DoesNotContain(" ", server, StringComparison.Ordinal);
        var parts = server.Split(':');
        Assert.Equal(2, parts.Length);
        Assert.Matches(@"^[a-z0-9-]+(\.[a-z0-9-]+)*\.invalid$", parts[0]);
        Assert.True(int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is > 0 and <= 65535);
        Assert.Equal(string.Empty, root.GetProperty("ProxyBypassList").GetString());
        Assert.Equal("fixed_servers", root.GetProperty("ProxyMode").GetString());
    }

    [Fact]
    public static void Reference_files_contain_only_documentation_addresses_and_invalid_hosts()
    {
        var files = new[]
        {
            RepoPaths.Combine("policies", "edge", "edge-proxysettings.example.json"),
            RepoPaths.Combine("policies", "examples", "approved-routes-inert.json"),
            RepoPaths.Combine("policies", "examples", "diagnostics-only.json"),
            RepoPaths.Combine("docs", "reference", "squid-x-proxy.conf.example"),
        };

        foreach (var file in files)
        {
            var offenders = new List<string>();
            foreach (var line in File.ReadAllLines(file))
            {
                // The Squid deny list names private ranges on purpose: it only blocks them.
                if (Regex.IsMatch(line, @"^\s*acl\s+blocked_nets\s+dst\b"))
                {
                    continue;
                }

                foreach (Match ip in AddressToken().Matches(line))
                {
                    if (!IsDocumentationAddress(ip.Value))
                    {
                        offenders.Add(Path.GetFileName(file) + ": " + ip.Value);
                    }
                }

                foreach (Match host in RealTld().Matches(line))
                {
                    offenders.Add(Path.GetFileName(file) + ": " + host.Value);
                }
            }

            Assert.True(offenders.Count == 0, "non-inert values: " + string.Join(", ", offenders));
        }
    }

    [Fact]
    public static void Squid_example_denies_by_default_and_allows_exactly_one_authenticated_pilot_destination()
    {
        var lines = File.ReadAllLines(RepoPaths.Combine("docs", "reference", "squid-x-proxy.conf.example"));
        var directives = lines.Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')).ToList();
        var access = directives.Where(d => d.StartsWith("http_access ", StringComparison.Ordinal)).ToList();

        Assert.Equal("http_access deny all", access[^1]);
        var allows = access.Where(a => a.StartsWith("http_access allow", StringComparison.Ordinal)).ToList();
        Assert.Equal(["http_access allow x_destinations"], allows);
        Assert.DoesNotContain(access, a => a.Contains("allow all", StringComparison.Ordinal) || a.Contains("localhost", StringComparison.Ordinal) || a.Contains("manager", StringComparison.Ordinal));
        // Every deny that protects the allow must come first.
        var allowIndex = access.IndexOf(allows[0]);
        foreach (var guard in new[] { "http_access deny !pilot_clients", "http_access deny blocked_nets", "http_access deny CONNECT !SSL_ports", "http_access deny !authenticated" })
        {
            Assert.InRange(access.IndexOf(guard), 0, allowIndex - 1);
        }

        // Every acl referenced by an http_access line is defined, and blocked_nets is only ever used with deny.
        var defined = directives.Where(d => d.StartsWith("acl ", StringComparison.Ordinal)).Select(d => d.Split(' ', StringSplitOptions.RemoveEmptyEntries)[1]).ToHashSet(StringComparer.Ordinal);
        foreach (var rule in access.Where(a => a != "http_access deny all"))
        {
            var names = rule.Split(' ', StringSplitOptions.RemoveEmptyEntries).Skip(2).Select(n => n.TrimStart('!'));
            Assert.All(names, n => Assert.Contains(n, defined));
        }

        Assert.DoesNotContain(access, a => a.Contains("allow", StringComparison.Ordinal) && a.Contains("blocked_nets", StringComparison.Ordinal));
        Assert.Contains("acl authenticated proxy_auth REQUIRED", directives);
    }

    [Fact]
    public static void Squid_example_has_no_interception_basic_auth_cache_peers_or_wildcard_destinations()
    {
        var directives = File.ReadAllLines(RepoPaths.Combine("docs", "reference", "squid-x-proxy.conf.example"))
            .Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')).ToList();

        foreach (var forbidden in new[] { "ssl_bump", "https_port", "intercept", "tproxy", "transparent", "sslcrtd", "cert=", "auth_param basic", "cache_peer", "always_direct", "never_direct", "tcp_outgoing_address", "dstdom_regex", "url_regex", "snmp_access allow", "icp_access allow", "htcp_access allow", "miss_access allow", "http_reply_access allow" })
        {
            Assert.DoesNotContain(directives, d => d.Contains(forbidden, StringComparison.OrdinalIgnoreCase));
        }

        var domains = directives
            .Select(d => Regex.Match(d, @"^acl\s+\S+\s+dstdomain\s+(.+)$"))
            .Where(m => m.Success)
            .SelectMany(m => m.Groups[1].Value.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            .ToList();
        Assert.NotEmpty(domains);
        Assert.All(domains, d => Assert.Matches(@"^\.?[a-z0-9-]+(\.[a-z0-9-]+)+\.invalid$", d));
        Assert.DoesNotContain(directives, d => d.Contains("0.0.0.0/0", StringComparison.Ordinal) || d.Contains("::/0", StringComparison.Ordinal));
        // Query strings and headers are not logged.
        Assert.Contains("strip_query_terms on", directives);
        Assert.DoesNotContain(directives, d => d.StartsWith("logformat", StringComparison.Ordinal) && (d.Contains("%>h", StringComparison.Ordinal) || d.Contains("%{", StringComparison.Ordinal) || d.Contains("%<h", StringComparison.Ordinal)));
    }

    [Fact]
    public static void Squid_blocked_networks_cover_loopback_private_link_local_metadata_and_cgnat()
    {
        var line = File.ReadAllLines(RepoPaths.Combine("docs", "reference", "squid-x-proxy.conf.example"))
            .Single(l => l.StartsWith("acl blocked_nets dst ", StringComparison.Ordinal));

        var nets = line["acl blocked_nets dst ".Length..].Split(' ', StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);
        Assert.Superset(
            new HashSet<string>(StringComparer.Ordinal) { "127.0.0.0/8", "169.254.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.169.254/32", "::1", "fc00::/7", "fe80::/10" },
            nets);
    }

    [Fact]
    public static void Policy_examples_are_inert_expired_and_kill_switched()
    {
        using var inert = JsonDocument.Parse(File.ReadAllText(RepoPaths.Combine("policies", "examples", "approved-routes-inert.json")));
        var root = inert.RootElement;
        var cutoff = new DateTimeOffset(2001, 1, 1, 0, 0, 0, TimeSpan.Zero);

        Assert.True(root.GetProperty("killSwitch").GetBoolean());
        Assert.StartsWith("EXAMPLE", root.GetProperty("authorization").GetProperty("reference").GetString(), StringComparison.Ordinal);
        Assert.True(DateTimeOffset.Parse(root.GetProperty("authorization").GetProperty("validUntilUtc").GetString()!, CultureInfo.InvariantCulture) < cutoff);
        Assert.Equal(JsonValueKind.Null, root.GetProperty("browser").GetProperty("approvedProxyEndpoint").ValueKind);
        foreach (var route in root.GetProperty("network").GetProperty("routeExceptions").EnumerateArray())
        {
            Assert.Equal("00000000-0000-0000-0000-000000000000", route.GetProperty("interfaceId").GetString());
            Assert.StartsWith("EXAMPLE", route.GetProperty("approvalReference").GetString(), StringComparison.Ordinal);
            Assert.True(DateTimeOffset.Parse(route.GetProperty("validUntilUtc").GetString()!, CultureInfo.InvariantCulture) < cutoff);
        }

        using var diagnostics = JsonDocument.Parse(File.ReadAllText(RepoPaths.Combine("policies", "examples", "diagnostics-only.json")));
        Assert.Equal("DiagnosticsOnly", diagnostics.RootElement.GetProperty("mode").GetString());
    }

    // ------------------------------------------------------------------ helpers

    private static void AssertHardenedSddl(string directory, string sddl, bool writable)
    {
        var descriptor = new RawSecurityDescriptor(sddl);
        Assert.True(descriptor.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclProtected), directory + ": DACL must be protected (no inherited Users ACEs)");
        Assert.NotNull(descriptor.DiscretionaryAcl);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value;
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null).Value;
        const int fullControl = 0x1F01FF;
        const int writeBits = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000; // data, append, EA, delete child, attributes, delete
        const int controlBits = 0x40000 | 0x80000 | unchecked((int)0xF0000000); // WRITE_DAC, WRITE_OWNER, GENERIC_*

        Assert.Equal(3, descriptor.DiscretionaryAcl.Count);
        foreach (var ace in descriptor.DiscretionaryAcl.Cast<CommonAce>())
        {
            Assert.Equal(AceType.AccessAllowed, ace.AceType);
            Assert.Equal(AceFlags.ObjectInherit | AceFlags.ContainerInherit, ace.AceFlags);
            Assert.DoesNotContain(ace.SecurityIdentifier.Value, ForbiddenAceSids);
            if (ace.SecurityIdentifier.Value == system || ace.SecurityIdentifier.Value == admins)
            {
                Assert.Equal(fullControl, ace.AccessMask);
            }
            else
            {
                Assert.Equal(0, ace.AccessMask & controlBits);
            }
        }

        var service = ServiceAce(sddl);
        Assert.StartsWith("S-1-5-80-", service.SecurityIdentifier.Value, StringComparison.Ordinal);
        Assert.NotEqual(0, service.AccessMask & 0x1); // the service can always read
        if (writable)
        {
            Assert.NotEqual(0, service.AccessMask & 0x2);
            Assert.Equal(0, service.AccessMask & 0x40); // no DELETE_CHILD on state/logs
        }
        else
        {
            Assert.Equal(0, service.AccessMask & writeBits); // the policy folder is read-only for the service
        }
    }

    private static CommonAce ServiceAce(string sddl) =>
        new RawSecurityDescriptor(sddl).DiscretionaryAcl!.Cast<CommonAce>().Single(a => a.SecurityIdentifier.Value.StartsWith("S-1-5-80-", StringComparison.Ordinal));

    private static bool IsDocumentationAddress(string token)
    {
        var address = token.Split('/')[0];
        if (!IPAddress.TryParse(address, out var ip))
        {
            return true;
        }

        var bytes = ip.GetAddressBytes();
        return ip.AddressFamily == AddressFamily.InterNetwork
            ? (bytes[0] == 192 && bytes[1] == 0 && bytes[2] == 2)
                || (bytes[0] == 198 && bytes[1] == 51 && bytes[2] == 100)
                || (bytes[0] == 203 && bytes[1] == 0 && bytes[2] == 113)
            : bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0D && bytes[3] == 0xB8;
    }

    private static List<string> DirectoryChain(Database db, string directory)
    {
        var chain = new List<string>();
        for (string? current = directory; !string.IsNullOrEmpty(current) && chain.Count < 32;)
        {
            chain.Add(current);
            current = Rows(db, "SELECT `Directory_Parent` FROM `Directory` WHERE `Directory` = '" + current + "'").Single().GetString(1);
        }

        return chain;
    }

    private static Database OpenMsi()
    {
        var path = Environment.GetEnvironmentVariable("NTM_MSI");
        if (string.IsNullOrWhiteSpace(path))
        {
            path = RepoPaths.Combine("installer", "bin", "Release", "NetworkTrafficManager.msi");
        }

        Assert.SkipWhen(!File.Exists(path), NoMsiReason);
        return new Database(path, DatabaseOpenMode.ReadOnly);
    }

    private static List<Record> Rows(Database db, string sql)
    {
        using var view = db.OpenView(sql);
        view.Execute();
        return [.. view];
    }

    private static XDocument LoadWxs() => XDocument.Load(RepoPaths.Combine("installer", "Package.wxs"));

    private static XDocument LoadAdmx() => XDocument.Load(RepoPaths.Combine("policies", "admx", "CompanyX.NetworkTrafficManager.admx"));

    private static XDocument LoadAdml(string culture) => XDocument.Load(RepoPaths.Combine("policies", "admx", culture, "CompanyX.NetworkTrafficManager.adml"));

    [GeneratedRegex(@"(?<![\w.])(?:\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?:/\d{1,3})?)(?![\w.])")]
    private static partial Regex AddressToken();

    [GeneratedRegex(@"\b(?:[a-z0-9-]+\.)+(?:com|net|org|it|io|eu|local|corp|lan|internal|edu|gov|info|biz|co|us|uk|de|fr)\b", RegexOptions.IgnoreCase)]
    private static partial Regex RealTld();
}
