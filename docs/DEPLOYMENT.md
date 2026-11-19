# Deployment guide (Active Directory / GPO)

This guide describes how an IT team deploys Network Traffic Manager (organisation placeholder `CompanyX`, product
`NetworkTrafficManager`) to a pilot group of Windows 11 computers with Group Policy. It covers requirement FR-14
(central install, uninstall, update and administrative kill switch) and the verification cases T18 (GPO applied to the pilot
group) and T20 (MSI upgrade and uninstall). The specification is the Italian original in [docs/SPECIFICATION.md](SPECIFICATION.md)
(section 14, "Distribuzione Active Directory").

Every command in this guide is documentation. Run it only in a lab first, from an elevated prompt where noted, and
adapt names and paths to your environment.

## 0. What is being deployed

| Item | Value |
|---|---|
| Service | `NetworkTrafficManager`, start type automatic, binary `NetworkTrafficManager.Service.exe` |
| Tray UI | `NetworkTrafficManager.UI.exe`, started at logon with standard privileges through an HKLM `Run` value (`--tray`) |
| CLI | `ntm.exe`, read-only diagnostics |
| Install folder | `%ProgramFiles%\CompanyX\NetworkTrafficManager\` |
| Data folder | `%ProgramData%\CompanyX\NetworkTrafficManager\` with `policy.json`, `state\` (journal, accepted-revision state), `logs\` |
| Policy registry key | `HKLM\SOFTWARE\Policies\CompanyX\NetworkTrafficManager` (values `KillSwitch`, `MaxMode`) |
| Local IPC | named pipe `\\.\pipe\CompanyX.NetworkTrafficManager.v1` with an explicit DACL; no TCP listener |
| Event Log | log `Application`, source `NetworkTrafficManager` (registered by the MSI, never by the UI or the service) |

Properties of the product that matter for a rollout:

- The default mode is `DiagnosticsOnly`: the agent observes and reports. It changes nothing on the endpoint.
- The optional approved-route module is IPv4 only, never creates a default or catch-all route, and stays inert unless
  every G0 condition holds (valid and authorised policy, administrative cap `MaxMode=ApprovedRoutes`, no kill switch,
  stable VPN, confirmed network identity, healthy journal, no conflict latch). See
  [ADR-003](adr/ADR-003-diagnostics-only-default-kill-switch.md) and [ADR-004](adr/ADR-004-approved-routes-g0-gated.md).
- There is no WFP filter, no kernel driver and no cloud telemetry (see
  [ADR-006](adr/ADR-006-no-wfp-driver-in-mvp.md)). IPv6 is monitored, never modified
  ([ADR-008](adr/ADR-008-ipv4-route-module-ipv6-monitored.md)).
- The agent does not touch the Ivanti/Pulse Secure client or its routes, and does not change WinHTTP or the system proxy.
- Browser proxying is a separate, optional, explicit Edge policy that is not part of the MSI
  ([ADR-005](adr/ADR-005-explicit-browser-proxy.md)).

The distribution model (signed per-machine MSI, GPO software installation, ADMX) is recorded in
[ADR-007](adr/ADR-007-msi-gpo-per-machine-distribution.md). Threats and controls are in
[THREAT-MODEL.md](THREAT-MODEL.md); day-2 operations are in [OPERATIONS-RUNBOOK.md](OPERATIONS-RUNBOOK.md).

## 1. Prerequisites and pilot group

1. Windows 11 target computers, domain joined, x64. The MSI is built self-contained, so no .NET runtime has to be installed
   separately; budget for a package of roughly 50 MB and for patching the bundled runtime by shipping a new MSI.
2. A computer security group for the pilot, for example `GG-NTM-Pilot-Computers`. Only computer accounts that are members of
   this group receive any of the GPOs below.
3. Decide, with the network and security teams, who approves a policy file and who owns the administrative cap (`MaxMode`).
   Approved routes need two independently controlled artifacts: the GPO value and an approved `policy.json`.
4. Make sure the target computers can reach the software share and a domain controller before the VPN connects (startup
   policy processing happens before the user starts Ivanti). Plan a restart if a computer does not process the software
   installation policy at the first refresh.
5. A code-signing certificate that the pilot computers trust, and a build of the MSI from the repository (see the README and
   `.github/workflows/ci.yml`; the CI workflow is [here](../.github/workflows/ci.yml)).
6. Never enable `AlwaysInstallElevated`. The product does not need it.

## 2. Build, sign and publish the MSI

1. Build the MSI from the published self-contained output of the service, the UI and the CLI (steps are in the README).
2. Sign the binaries and the MSI with the organisation code-signing certificate, then record the SHA-256 of the MSI and keep
   the SBOM next to it.
3. Copy the signed MSI to a UNC share that is read-only for the pilot computers, for example
   `\\fileserver\software$\CompanyX\NetworkTrafficManager\`. Grant `Read` to `GG-NTM-Pilot-Computers` (computer accounts)
   and write access only to the administrators who publish packages. A writable share is a supply-chain risk.
4. Verify the signature from a clean workstation before linking the package (the output is only as good as the trust
   configuration of that workstation):

```powershell
Get-AuthenticodeSignature "\\fileserver\software$\CompanyX\NetworkTrafficManager\NetworkTrafficManager.msi" |
    Format-List Status, StatusMessage, SignerCertificate
```

The MSI file name above is illustrative.

### Service account (MSI property `SERVICEACCOUNT`)

| Value | When | Consequence |
|---|---|---|
| `NT SERVICE\NetworkTrafficManager` (default) | Every pilot phase that only diagnoses (`DiagnosticsOnly`) | Least privilege virtual account. It cannot write routes: if approved routes were ever allowed, the OS would deny the write and the module would report `Blocked`. |
| `LocalSystem` | Only for G0 route pilots that have a signed-off approval | Required for the OS to accept route writes. Larger blast radius, so keep it to the smallest approved set of computers. |

A GPO "Software installation" assignment cannot pass command-line properties. To set the property, create a Windows
Installer transform (`.mst`, for example with Orca or WiX tooling) that sets `SERVICEACCOUNT=LocalSystem`, store it next to
the MSI and add it on the **Modifications** tab of the package in step 3. Use a separate package and a separate pilot group
for the LocalSystem variant. Do not edit the service account by hand after installation: the UI accepts a pipe owned by
`S-1-5-18` or by the service SID, and an unexpected owner is treated as an untrusted service.

Other installer facts an IT team should know:

- The service image path is quoted. The MSI keeps the default Authenticated Users query rights on the service object and
  does not change the service DACL.
- Recovery actions are restart, restart, none, with a reset period of one day and a 60 second delay. They apply to
  crashes only; see "Recovery on non-crash exits" below.
- The MSI is intended to set protected ACLs on the data folder (administrators and SYSTEM full control, the service identity
  read on the folder, write on `state\` and `logs\`). Treat the actual result as something to verify in the lab
  (section 8); the service also enforces the `state` and `logs` ACLs when it starts.

## 3. Install with GPO Software installation (assigned)

1. Open Group Policy Management and create a GPO, for example `NTM - Agent install (pilot)`.
2. Link it to the OU that contains the pilot computers. Under **Security Filtering** remove `Authenticated Users` and add
   `GG-NTM-Pilot-Computers`. Keep `Read` for the computer accounts (or for `Domain Computers`) in the delegation tab so the
   GPO can be read, and give `Apply group policy` only to the pilot group.
3. Edit the GPO: `Computer Configuration > Policies > Software Settings > Software installation`.
4. **New > Package**, enter the UNC path (not a mapped drive), choose **Assigned**. Add the `.mst` on the Modifications tab if
   you need `SERVICEACCOUNT=LocalSystem`.
5. Optionally enable `Computer Configuration > Policies > Administrative Templates > System > Logon > Always wait for the
   network at computer startup and logon` for the pilot, so that assignment is applied at the first startup after the
   computer is added to the group.
6. If you use another endpoint-management tool for MSI deployment, the same MSI and the same transform apply. Keep the
   assignment on computers, never on users.

Updates and removal (T20): publish the new signed MSI with a higher version and either use the GPO **Upgrades** tab or
redeploy. To uninstall, remove the package from the GPO and choose **Immediately uninstall the software from users and
computers**. On stop and on uninstall the service rolls back any route it owns within a 10 second budget, and it never removes
routes it does not own (including Ivanti's). Check the health of the Y network before and after the change, and verify the
previous state afterwards (section 8).

### Recovery on non-crash exits (`sc failureflag`)

The Windows Installer cannot set the "failure actions on non-crash failures" flag (the WiX element is rejected at build
time) and the service does not set it itself. Without the flag, a service that stops with a non-zero exit code but does not
crash does not trigger the restart actions. Set it with a computer **startup script** in a GPO linked to the same pilot
group, so it runs as SYSTEM after the package is assigned:

```powershell
# Startup script (Computer Configuration > Policies > Windows Settings > Scripts > Startup > PowerShell Scripts)
# Idempotent: harmless to run at every start. The service must be installed first (the next start after installation is enough).
sc.exe failureflag NetworkTrafficManager 1
```

Verify with `sc.exe qfailureflag NetworkTrafficManager` (expected `FAILURE_ACTIONS_ON_NONCRASH_FAILURES : TRUE`) and
`sc.exe qfailure NetworkTrafficManager`. Until this script has run, a non-crash exit leaves the service stopped, and the tray
UI reports the service as unavailable. This is a documented limitation, not a coded behaviour.

## 4. ADMX in the Central Store: `KillSwitch` and `MaxMode`

The ADMX and its language files are in the repository under `policies/admx/`
([ADMX](../policies/admx/CompanyX.NetworkTrafficManager.admx); the `en-US` and `it-IT` ADML files sit in the matching
language folders). Copy them to the domain Central Store:

```text
\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions\CompanyX.NetworkTrafficManager.admx
\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions\en-US\CompanyX.NetworkTrafficManager.adml
\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions\it-IT\CompanyX.NetworkTrafficManager.adml
```

Create a GPO for the agent policy, for example `NTM - Agent policy (pilot)`, linked and filtered like the install GPO. The
template appears under `Computer Configuration > Policies > Administrative Templates > CompanyX > NetworkTrafficManager`.
It writes two machine values under `HKLM\SOFTWARE\Policies\CompanyX\NetworkTrafficManager`:

| Setting | Value | Meaning |
|---|---|---|
| `KillSwitch` | `REG_DWORD`, `1` = enabled | Administrative kill switch. It is ORed with the `killSwitch` field of `policy.json`: either one forces the agent to perform no active operation and to remove only the routes it owns. `0` or not configured leaves the decision to the file. It does not revoke Edge policies and never changes Ivanti. |
| `MaxMode` | `REG_SZ`, `DiagnosticsOnly` or `ApprovedRoutes` | Administrative cap on the mode requested by the file. The effective mode can never be higher than the cap. |

Rules to keep in mind:

- If `MaxMode` is **absent**, empty or invalid, the effective mode is `DiagnosticsOnly`, whatever `policy.json` says. A new
  computer therefore never reaches approved routes by accident.
- To allow an approved-route pilot, set `MaxMode=ApprovedRoutes` in a **separate** GPO that targets only the computers
  approved for it, and also deliver an approved `policy.json` (section 5). Removing the GPO value, or setting
  `DiagnosticsOnly`, closes the gate: the agent rolls back its own routes immediately.
- To stop active operations quickly, enable `KillSwitch` in the agent policy GPO. This is the fastest administrative lever
  and does not depend on editing the file.
- There is no setting that redirects the policy file path. The location is fixed on purpose.
- Probes, logging and the rest of the behaviour are configured only in `policy.json`, so the precedence stays unambiguous.

Quick check on a pilot computer (read-only):

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\CompanyX\NetworkTrafficManager' | Format-List KillSwitch, MaxMode
```

## 5. Deliver `policy.json` with Group Policy Preferences Files

The agent reads one fixed file, `%ProgramData%\CompanyX\NetworkTrafficManager\policy.json`, and polls it about every five
minutes (comparing a hash). The file and its location are checked by the service, and its contents are validated; an
invalid, expired or unauthorised file is rejected and the agent stays in `DiagnosticsOnly` (fail closed). The JSON Schema is
[policies/ntm-policy.schema.json](../policies/ntm-policy.schema.json) and the shipped inert examples are
[diagnostics-only.json](../policies/examples/diagnostics-only.json) and
[approved-routes-inert.json](../policies/examples/approved-routes-inert.json) (the second one is expired on purpose and uses
documentation addresses only).

1. Author and review the policy in your normal change process. Validate it on an administrative workstation before
   publishing, with the read-only CLI: `ntm validate-policy .\policy.json` (exit code 0 means valid; the output shows the
   effective mode after the GPO cap and the kill switch).
2. Store the approved file on a share that only administrators can write, for example
   `\\<domain>\SYSVOL\<domain>\Policies\{GPO-GUID}\Machine\NTM\policy.json` or a dedicated read-only share.
3. In the agent policy GPO open `Computer Configuration > Preferences > Windows Settings > Files` and add a **File** item:
   - Action `Replace`, source file the approved path above.
   - Destination `%ProgramData%\CompanyX\NetworkTrafficManager\policy.json`.
   - **Common** tab: do **not** select "Run in logged-on user's security context", so the item runs as SYSTEM; add
     item-level targeting on the pilot security group if the GPO scope is wider than the pilot.
4. Replace atomically. A reader must never see a half-written file. Preferably publish the new version on the share under
   a temporary name and rename it over the published file in one operation (a rename on the same volume), and bump the
   `revision` number on every change. If the item is replaced in place on the endpoint, the service still rejects an
   incomplete or malformed file and keeps the last accepted policy (an ambiguous file never deletes anything).
5. Rules the service enforces and that change how you operate:
   - `revision` must grow. A lower revision is rejected; going back needs an administrator to reset the accepted-revision
     state file (`state\service-state.json`) on the computer.
   - A `policyId` different from the last accepted one is rejected (fail closed). Replacing a policy with a new id needs an
     administrator to reset `state\service-state.json` on the computer first.
   - An approved-route policy needs a valid authorisation reference and an expiry (`validUntilUtc`). If the domain controller
     is unreachable the expiry still bounds what the endpoint can do.
   - The policy file is read-only for the service; the journal and logs are the only things the service writes.
6. Do not hand-edit `policy.json` on endpoints, and do not put secrets or credentials in it. Probes never send credentials.

### Approved routes: points for network engineers

The route module is an exception mechanism for a small set of approved IPv4 destinations. Before any G0 pilot, have the
network engineers of both sides review these built-in limits and the policy content:

- **Minimum prefix length /8.** Anything shorter, including `0.0.0.0/0` and halves such as `0.0.0.0/1`, is rejected as a
  catch-all. The agent never writes a default route.
- **Reserved IPv4 ranges are always rejected, and the list is flagged for review by the network engineers.** Any prefix that
  overlaps `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4` or `240.0.0.0/4` is refused. RFC 1918 space is not on the list, so
  protection of internal ranges relies on `protectedPrefixes` in the policy. Confirm that the list is right for your
  address plan before approving any exception.
- A route exception must not overlap any protected prefix (X or Y), must stay inside its validity window, must bind to an
  approved interface, and is refused when its prefix covers a DNS server or gateway of the VPN or an NRPT server.
- IPv6 prefixes are rejected; IPv6 is only monitored.
- Routes are written to the active store (not persistent), owned by the agent through a journal, and removed on every
  gate closure, stop and uninstall. The agent does not retry a route that was removed by someone else (conflict latch).

## 6. Separate Edge GPO (optional browser proxy pilot)

Browser proxying is not done by the agent and is not part of the MSI. If the pilot includes it, use a **separate** GPO so that
targeting and rollback are independent from the agent. Prerequisite: an explicit forward proxy in a zone administered by X
(see the INERT reference [squid-x-proxy.conf.example](reference/squid-x-proxy.conf.example); replace every documentation
value only after G0, and see [ADR-005](adr/ADR-005-explicit-browser-proxy.md)). Install the current Microsoft Edge ADMX
templates in the Central Store first.

1. Create `NTM - Edge proxy (pilot)`. Scope it to the pilot group (Security Filtering and, if user scope is used,
   loopback processing or user-level targeting). Do not link it to a wide OU.
2. Set `Computer Configuration > Policies > Administrative Templates > Microsoft Edge > Proxy server > Proxy settings`
   to the JSON in [edge-proxysettings.example.json](../policies/edge/edge-proxysettings.example.json), with your real proxy
   host:

```json
{ "ProxyMode": "fixed_servers", "ProxyServer": "proxy-x.example.invalid:3128", "ProxyBypassList": "" }
```

   The example host is under `.invalid` on purpose and does nothing until you replace it. It is a value template, not a
   `.reg` file, so it cannot apply itself.
3. Do not configure the legacy `ProxyMode`, `ProxyServer`, `ProxyPacUrl` or `ProxyBypassList` policies in the same or in
   another applicable GPO at the same time. Mixing them with `ProxySettings` creates conflicts.
4. A browser proxy does not carry UDP, QUIC/HTTP3, WebRTC or DNS-over-HTTPS by itself. Decide and test explicitly (T17):
   - `QuicAllowed` = `0` (`REG_DWORD`) so that Edge does not use QUIC around the proxy.
   - `DnsOverHttpsMode` (`REG_SZ`): choose the value that matches your DNS design (for example `off` to keep the corporate
     resolver in charge) and confirm in `edge://policy` that it applies.
   - `WebRtcIPHandling` (`REG_SZ`): choose a value that limits local and public address exposure (for example
     `disable_non_proxied_udp`) and test the web applications that depend on WebRTC.
   - Do not assume two Edge profiles separate traffic. The policy applies to every window and profile it reaches; use a
     distinct browser for Y if Y traffic must not go through the proxy.
5. Do not modify WinHTTP or the system-wide proxy.
6. Rollback plan, written before enabling: keep the previous GPO state (backup or documented settings); to roll back,
   remove the Edge proxy GPO or replace it with the previous one, run `gpupdate /force`, and confirm in `edge://policy`
   that no residual proxy configuration remains. If you ever applied the setting through Group Policy Preferences, remember
   that preference values can be tattooed; remove them explicitly with a Delete action.
7. Server-side revocation (ACL changes on the proxy) is the fallback when the domain controller is unreachable, because the
   agent kill switch does not revoke Edge policies.

## 7. Rollout order

1. Lab VM: install by hand, run section 8 verification, test upgrade and uninstall (T20), test the `LocalSystem` transform.
2. Pilot group, `DiagnosticsOnly`: software installation GPO, startup script (`sc failureflag`), ADMX, and a
   `diagnostics-only` policy. Leave `MaxMode` not configured. Run for at least one VPN connect/disconnect cycle per device
   type and collect reports.
3. Optional: Edge proxy GPO for a smaller group (section 6).
4. Only after the G0 sign-off: a separate GPO that sets `MaxMode=ApprovedRoutes` for the approved computers, the
   `LocalSystem` variant of the package for those computers, and the approved policy file. Keep `KillSwitch` ready.
5. Stop criteria: an incomplete rollback, an unexpected Ivanti change or a Y-health regression stops the rollout. Enable
   `KillSwitch`, follow the revocation plan in [OPERATIONS-RUNBOOK.md](OPERATIONS-RUNBOOK.md) and open an incident.

## 8. Verification (T18, T20)

Run on a pilot computer and on a computer **outside** the pilot group (T18 expects that only the intended devices receive
the configuration and the installer). Read-only commands unless stated.

| Check | Command or place | Expected |
|---|---|---|
| GPO applied | `gpresult /h "$env:TEMP\gp.html" /f` (elevated, computer scope) | The install, agent-policy and (if used) Edge GPOs are listed as applied on pilot computers and absent elsewhere |
| Service installed | `sc.exe qc NetworkTrafficManager` | `START_TYPE AUTO_START`, quoted `BINARY_PATH_NAME`, `SERVICE_START_NAME` equal to the chosen account |
| Service running | `sc.exe query NetworkTrafficManager` | `RUNNING` |
| Non-crash recovery | `sc.exe qfailureflag NetworkTrafficManager` | `TRUE` after the startup script has run |
| Binary signatures | `Get-AuthenticodeSignature "$env:ProgramFiles\CompanyX\NetworkTrafficManager\*.exe"` | `Status` is `Valid` and the signer is your certificate |
| Data folder ACLs | `icacls "$env:ProgramData\CompanyX\NetworkTrafficManager"` and the `state`, `logs` subfolders | No write access for ordinary users; write for the service identity only on `state` and `logs` |
| Registry policy | `Get-ItemProperty 'HKLM:\SOFTWARE\Policies\CompanyX\NetworkTrafficManager'` | `KillSwitch` and `MaxMode` as configured (absent means `DiagnosticsOnly`) |
| Policy accepted | Event Viewer, Windows Logs > Application, source `NetworkTrafficManager` | Start event, then a policy accepted or rejected event; see the table of Event IDs in [OPERATIONS-RUNBOOK.md](OPERATIONS-RUNBOOK.md) |
| Policy file valid | `ntm validate-policy "$env:ProgramData\CompanyX\NetworkTrafficManager\policy.json"` | `valid` true; `mode` is the effective mode (`DiagnosticsOnly` unless the cap allows more) |
| Edge policy | `edge://policy` in Edge, or `ntm edge` | The Edge values come from the intended GPO, with no conflict warnings |
| UI | Log on as a standard user | The tray icon appears and shows the status; no UAC prompt |
| No network listener | `Get-NetTCPConnection -State Listen \| Where-Object OwningProcess -eq (Get-Process NetworkTrafficManager.Service).Id` (elevated) | No result: the agent exposes only the local pipe, and remote access to the pipe is denied (T15) |
| Uninstall / upgrade | Redeploy a newer MSI, then remove it in the lab | Ivanti service and its routes are unchanged; the agent's own routes are gone; previous state restored (T20) |

For a support report, collect the sanitised diagnostics with the read-only script
[Collect-NtmDiagnostics.ps1](../scripts/Collect-NtmDiagnostics.ps1) or use the export in the UI; the details are in the
runbook.

## 9. Recovery and limits

- **Service stopped by a non-crash exit** before the `sc failureflag` step has run: no automatic restart. Run the startup
  script step and restart the service (`sc.exe start NetworkTrafficManager`).
- **Domain controller unreachable:** policy expiry bounds what the agent can do on the endpoint (an expired approved-route
  policy closes the gate and routes are rolled back). The agent kill switch cannot revoke Edge policies that are already
  applied; use the server-side revocation procedure for the proxy.
- **Rollback incomplete** (the journal still lists routes that could not be removed): stop the rollout, leave the computer in
  `KillSwitch`, and follow the incident handling in the runbook. Do not delete the journal by hand.
- **Policy id or revision reset:** documented in section 5. Only an administrator can reset `state\service-state.json`.
- **Installer ACLs are lab-verified, not assumed:** confirm the data folder ACLs with `icacls` on a lab machine for each new
  package build (section 8).

## 10. Not covered in this version

These items were considered and are deferred, not built: CIM-based effective NRPT reading, a direct-server DNS probe, proxy
credentials for probes, a CLI `--sanitize` option, role-based unmasking of reports, tray balloon notifications, a CLI
`reload-policy` command (IT restarts the service or waits for the poll) and journal compaction. There is also no WFP filter,
no driver and no cloud telemetry in this version. The product reports state and applies only approved, reviewed changes;
the assessment of a deployment remains the responsibility of the organisation.
