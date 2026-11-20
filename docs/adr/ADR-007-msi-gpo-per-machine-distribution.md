# ADR-007: Per-machine MSI distributed by GPO to pilot computers

## Status

To approve (SPEC 19.2: to be verified with IT X).

## Context

The agent is installed and managed by X's IT on domain PCs where employees are standard users. The service, its files and its
policy must be writable only by administrators and the service identity, the UI must start at logon without elevation, and
installation, update, rollback and the kill switch must use the administrative channel X already operates (AD, GPO, an endpoint
management tool). The policy input must keep working when the DC is not reachable, for example during a full tunnel.

## Decision

- Package: a per-machine, Authenticode-signed MSI built with WiX 5.0.2 ([ADR-001](ADR-001-dotnet10-wpf-win11.md)), placed on a
  read-only UNC share and assigned through `Computer Configuration > Policies > Software Settings > Software installation` (or the
  endpoint tool in use), to a pilot group such as `GG-NTM-Pilot-Computers`. No `AlwaysInstallElevated`. A software bill of
  materials accompanies the release.
- Layout: binaries under `%ProgramFiles%\CompanyX\NetworkTrafficManager\` (`NetworkTrafficManager.Service.exe`,
  `NetworkTrafficManager.UI.exe`, `ntm.exe`); data under `%ProgramData%\CompanyX\NetworkTrafficManager\` (`policy.json`,
  `state\`, `logs\`, with the route journal in `state`); policy values under `HKLM\SOFTWARE\Policies\CompanyX\NetworkTrafficManager`.
  User-only UI settings in `%LocalAppData%` never influence the policy.
- Service account: the default is the virtual account `NT SERVICE\NetworkTrafficManager` (least privilege, enough for the
  diagnostic mode). The public MSI property `SERVICEACCOUNT=LocalSystem` is meant only for G0 route pilots where the route write
  needs it; LocalSystem has very broad privileges and its use is an explicit decision of IT. Under the virtual account, an OS
  denial of a route write ends in `Blocked`. The UI accepts a pipe server owned by S-1-5-18 or by the service SID. The service
  image path is quoted, and Authenticated Users keep SCM query rights (no change of the service DACL). Non-crash exits are not
  restarted by default; `sc failureflag NetworkTrafficManager 1` is documented in the [deployment guide](../DEPLOYMENT.md), not
  coded.
- Protected ProgramData DACLs: the data directory is `D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;<serviceSid>)` (read
  and execute for the service SID, no access for users); `state` and `logs` additionally grant the service SID modify rights
  (`0x1301bf`), so the policy is read-only to the service and the journal and logs are writable by it. `<serviceSid>` is the pinned
  S-1-5-80-... value of `NetworkTrafficManager`, recomputed by a deployment test. The service re-enforces the `state` and `logs`
  DACLs at startup and checks reparse points.
- UI start: a value under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` runs
  `"[INSTALLFOLDER]NetworkTrafficManager.UI.exe" --tray` at logon with standard privileges.
- Policy delivery: a dedicated agent GPO. `policy.json` is delivered by Group Policy Preferences Files (runs as SYSTEM) and
  replaced atomically; the ADMX/ADML (en-US and it-IT) expose `KillSwitch` and `MaxMode` ([ADR-003](ADR-003-diagnostics-only-default-kill-switch.md)).
  The Edge proxy GPO is separate with its own targeting ([ADR-005](ADR-005-explicit-browser-proxy.md)).
- Event Log: the MSI registers the source; the service writes events and never creates the source, and refuses to write when the
  source is missing. The UI never writes to the log.
- Update and uninstall go through the administrative channel; owned routes are rolled back within a 10 s budget on service stop,
  and pre-existing or Ivanti routes are never touched. Verification uses `gpresult /h`, `sc qc NetworkTrafficManager`,
  `Get-AuthenticodeSignature`, `edge://policy` and the Event Viewer source.

## Consequences

- IT keeps control of install, update, removal, policy and kill switch; users cannot change any of them.
- The default account cannot write routes, so a route pilot needs a conscious change to LocalSystem, the cost being a broader
  privilege to constrain through ACLs and the pipe checks.
- Non-crash service exits are not restarted unless IT sets the failure flag, a documented limitation.
- The pilot depends on reaching the MSI share and DC before the VPN connects, and on IT approving this model.
- The MSI is built separately from the solution, and a DACL or SID change needs the MSI tests to be updated together.

## SPEC references

[docs/SPECIFICATION.md](../SPECIFICATION.md) (Italian original) sections 10.1 (privilege model), 14.1 (paths), 14.2 (GPO and MSI), 14.3 (update and
rollback), 15.1 (audit), 19.2 (ADR-007). Related: [Deployment guide](../DEPLOYMENT.md), [Runbook](../OPERATIONS-RUNBOOK.md),
[ADR-002](ADR-002-ui-service-separation-local-ipc.md), [ADMX template](../../policies/admx/CompanyX.NetworkTrafficManager.admx).
