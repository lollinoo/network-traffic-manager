# Operations runbook

Audience: CompanyX help desk, endpoint administrators and network engineers who run NetworkTrafficManager (the agent) on Windows 11
domain-joined PCs. The product specification is the Italian original, kept in [docs/SPECIFICATION.md](SPECIFICATION.md); the section numbers cited
below (SPEC 11, 14.3, 15.1, FR-14, T19, T20) refer to it. Installation and GPO setup are in [DEPLOYMENT](DEPLOYMENT.md); the
threat model is in [THREAT-MODEL](THREAT-MODEL.md); the repository overview is in [README](../README.md).

## 1. Ground rules

- The agent is **diagnostics-first**. The default mode is `DiagnosticsOnly`: it inventories the network, probes approved targets and
  reports. It does not change routes, DNS, proxy, firewall or Ivanti settings. See
  [ADR-003](adr/ADR-003-diagnostics-only-default-kill-switch.md).
- The approved-route module is optional, IPv4 only, and **inert unless every G0 condition holds** (written authorisation, approved
  exception list, pilot PC, VPN compatibility checked with company Y, VPN connected with sufficient confidence, corporate network
  identity confirmed). It never creates a default or catch-all route (prefix /0 and /1 are refused; the minimum prefix is /8; a
  reserved-range list is also refused). The /8 minimum and the reserved list are flagged for network engineers to confirm. See
  [ADR-004](adr/ADR-004-approved-routes-g0-gated.md).
- There is no WFP filter, no kernel driver and no cloud telemetry. See [ADR-006](adr/ADR-006-no-wfp-driver-in-mvp.md).
- Never remove, edit or "fix" a route, metric or filter that belongs to Ivanti or to the existing X/Y configuration. The agent only
  ever removes routes it owns, as recorded in its journal.
- The UI shows state, not guarantees. Do not describe a machine as safe or compliant on the strength of the UI; the agent reports
  evidence and a status code, nothing more.
- A reported diagnosis is a hypothesis unless the evidence is sufficient. `ENFORCEMENT_SUSPECTED` is never a definitive statement that
  the VPN blocks a destination.

### 1.1 Locations and names

| Item | Value |
|---|---|
| Service name / Event Log source | `NetworkTrafficManager` (Event Log: `Application`) |
| Executables | `NetworkTrafficManager.Service.exe`, `NetworkTrafficManager.UI.exe`, `ntm.exe` (read-only CLI) |
| Install folder | `%ProgramFiles%\CompanyX\NetworkTrafficManager\` |
| Data folder | `%ProgramData%\CompanyX\NetworkTrafficManager\` |
| Policy file | `policy.json` in the data folder (delivered by GPO/GPP; the service only reads it) |
| Route journal | `state\journal.jsonl` (append-only, written by the service) |
| Accepted-revision state | `state\service-state.json` |
| Audit logs | `logs\ntm-yyyyMMdd.jsonl`, `logs\ntm-yyyyMMdd.NNN.jsonl` when a day rolls over by size |
| GPO values | `HKLM\SOFTWARE\Policies\CompanyX\NetworkTrafficManager`: `KillSwitch` (DWORD) and `MaxMode` (REG_SZ) |
| Pipe (UI to service) | `\\.\pipe\CompanyX.NetworkTrafficManager.v1`, explicit DACL, local only, no TCP listener |
| Service account | default `NT SERVICE\NetworkTrafficManager`; `LocalSystem` only for G0 route pilots (MSI property `SERVICEACCOUNT`) |

Effective kill switch = the policy file `killSwitch` OR the GPO `KillSwitch` DWORD. Effective mode is capped by the GPO `MaxMode`
(absent or invalid means `DiagnosticsOnly`). Either one is enough to stop all route activity.

### 1.2 Service states

| State | Meaning | Typical help-desk reading |
|---|---|---|
| `Starting` | Loading state, policy and snapshot, recovering the journal | Transient; wait a minute |
| `Monitoring` | Diagnostics only (no valid approval, kill switch, `DiagnosticsOnly`, expired, or mode capped) | Normal for most PCs |
| `AwaitingApproval` | Route mode is allowed but the gate is closed (VPN not confirmed connected, identity unconfirmed) | Normal off the corporate network |
| `Applying` | Writing approved routes | Transient |
| `Healthy` | Approved routes in place and verified | Normal for pilot PCs |
| `Degraded` | The agent cannot trust its own state (see 5.2) | Escalate to endpoint admin |
| `Blocked` | A no-retry latch is active (see 5.1) | Escalate to network engineer |
| `RollingBack` | Removing owned routes | Transient (10 s budget on stop) |
| `Stopped` | Service stopped | Check why |

## 2. Event IDs (SPEC 15.1)

Source `NetworkTrafficManager`, log `Application`. The service never creates the event source; the MSI does. If the source is not
registered (for example console mode, or a broken install) the Event Log sink is disabled after the first record and everything still
goes to `logs\*.jsonl`. Filter by **provider and ID**: ID 1000 also exists in the generic Application Error source. Every record has
UTC time, agent version, policy ID/revision, correlation ID, severity, a code and minimal context. Repetitive events are rate limited,
so a missing repeat does not mean the condition ended. Within a window only the first event of a kind is written at once. When the
window ends, the most recent suppressed one is written too, with `suppressed=` counting the others, so the final state of a burst is
always on record at most one window later. Its UTC time is when it was observed; the Event Log time is when it was written.

| ID | Event | Severity | Typical codes | Operator action |
|---|---|---|---|---|
| 1000 | Service start/stop, fault, state-machine violation | Info / Error | `SERVICE_STARTED`, `SERVICE_STOPPED`, `SERVICE_FAULT`, `STATE_MACHINE_VIOLATION` | Start/stop pairs outside maintenance are suspicious: check the service control log and 1400/1401 around the stop. `SERVICE_FAULT`: collect a support report (section 4) and the latest `logs\` file, then restart; repeated faults go to the endpoint admin. `STATE_MACHINE_VIOLATION`: an internal defect; the service goes `Degraded` (section 5.2), so collect a support report and escalate to the endpoint admin. A second instance (or a console-mode run while the service runs) writes **no event**: it prints one line on stderr and exits with code 2; stop the extra instance. If another process holds the single-instance name, the service still starts (the SCM guarantees one instance) and writes event 1600 `SINGLE_INSTANCE_SQUATTED`; a console-mode run refuses to start (exit code 2). |
| 1100 | Network or VPN state change | Info | `NETWORK_CHANGED`, `VPN_STATE_CHANGED` | Informational. Use it to correlate user reports with the moment the VPN or network changed. Logged at most once per 60 s with a suppressed count. |
| 1200 | Policy accepted | Info | `POLICY_ACCEPTED` | Confirms the revision and mode now in force; context shows whether a latch was cleared. Compare with the change ticket. |
| 1201 | Policy rejected, missing, expired or downgraded | Warning | `POLICY_INVALID`, `POLICY_EXPIRED`, `NO_APPROVAL` | Run `ntm validate-policy <file>` on the delivered file and read the issue codes. Fix the file and redeliver with a higher revision. A different `policyId` or a lower `revision` than the last accepted one is **rejected** (fail closed); see 5.3. An expired authorisation returns the agent to `Monitoring` and rolls owned routes back. |
| 1300 | Route plan generated (plan changed) | Info | `PLAN_GENERATED` | Informational. Nothing is written yet. Counts of adds, removes, pre-existing and rejected entries are in the context. |
| 1301 | Approved route applied (one event per route) | Info | `EXCEPTION_APPLIED` | Expected only on G0 pilot PCs. If seen elsewhere, treat as a policy error: set the kill switch (section 7, step 1) and open an incident. |
| 1302 | Conflict, external removal, OS denial, ambiguity, guard refusal or insecure data directory; changes suspended | Error | `ROUTE_CONFLICT`, `ENFORCEMENT_SUSPECTED`, `OWNERSHIP_AMBIGUOUS`, `ROUTE_GUARD_REFUSED`, `DATA_DIR_INSECURE` | Section 5.1 (`Blocked`) or 5.2 (`Degraded`). Do not re-apply or retry by hand. `DATA_DIR_INSECURE`: someone changed the ACL or replaced a folder with a reparse point under the data folder; restore the ACL through the installer/GPO and open a security incident. |
| 1400 | Rollback completed | Info | `ROLLBACK_COMPLETED`, `RECOVERY_ROLLBACK` | Good outcome. After a kill switch, revocation, stop or upgrade this is the proof that owned routes are gone; confirm with the journal (section 6.3). |
| 1401 | Rollback incomplete, or journal/state corrupt, or ambiguous recovery | Error | `ROLLBACK_INCOMPLETE`, `STATE_CORRUPT` | Section 5.2. Stop any rollout and open an incident (revocation step 5). |
| 1500 | Probe result differs from its expectation | Warning | the probe outcome, for example `DNS_FAILURE`, `TCP_TIMEOUT`, `PROXY_UNAVAILABLE`, `TLS_VALIDATION_FAILED` | The code is the wire name of the probe outcome (there is no generic probe-failed code, and no recovery event). Map it with section 3, then compare the failing target with the same test from `ntm probe` (user context). First failure, then at most one per probe per 15 min. |
| 1600 | IPC access denied, or pipe name held by another process | Warning | `IPC_ACCESS_DENIED`, `IPC_LISTENER_SQUATTED`, `SINGLE_INSTANCE_SQUATTED` | The pipe rejected a caller that is not allowed (not an interactive local user, or a non-administrator asking for an administrator operation). One-off events from a user session are usually a UI bug; repeated events from one SID or from a non-interactive account are a security event. `IPC_LISTENER_SQUATTED`: another process created the pipe name first, so the agent stops listening; treat it as a security incident. `SINGLE_INSTANCE_SQUATTED`: another process created the service's single-instance name first; the service keeps running, but treat it as a security incident. The Event Log record carries **no caller identity**, because the Application log is readable by every interactive user. The caller SID, session ID and client PID of a denied attempt are recorded **only in the JSONL audit file** (`logs\`, service and administrator access); read them there (`callerSid`, `sessionId`, `clientPid`). They are never in the Event Log, the UI or any IPC output. |

JSONL-only entries (no Event Log record): `REPORT_EXPORTED`, `DIAGNOSTICS_STARTED`, `IPC_RATE_LIMITED`, `IPC_INVALID_REQUEST`, `IPC_LISTENER_FAULT`, `IPC_HANDLER_FAULT`.

## 3. Status codes (SPEC 11) and help-desk actions

The UI shows one of these codes; the wire name (as in the JSON export and the audit log) is the upper-case form. When several apply,
the highest one in this table is shown: `ROLLBACK_INCOMPLETE` first, then `ROUTE_CONFLICT`/`ENFORCEMENT_SUSPECTED`, `POLICY_INVALID`,
`NO_APPROVAL`, `VPN_STATE_UNKNOWN`, then probe-derived `DNS_FAILURE`/`PROXY_UNAVAILABLE`, otherwise `OK`.

| Code | Meaning | Help-desk action |
|---|---|---|
| `OK` | No anomaly found among the checks performed. It is not a guarantee about the network. | None. |
| `VPN_STATE_UNKNOWN` | The VPN state could not be confirmed (adapter, service and vendor events disagree, or the inventory was incomplete). The route module stays closed. | Ask the user to reconnect Ivanti once, then re-run the diagnostics. If it persists, collect a support report and `ntm snapshot`; the VPN adapter and service names must match the policy `vpn` section. Do not touch Ivanti settings. |
| `POLICY_INVALID` | `policy.json` is missing, unreadable, insecure (ACL/reparse), malformed or failed validation. The agent runs diagnostics only. | `ntm validate-policy <file>`; read the issue codes; fix and redeliver with a higher revision (see [schema](../policies/ntm-policy.schema.json) and [examples](../policies/examples/diagnostics-only.json)). Check GPP delivery and the folder ACL. |
| `NO_APPROVAL` | No valid, current approval for any network change. This is the normal state of `DiagnosticsOnly`, of an active kill switch, of a mode cap, and of an expired authorisation. | Usually none. If the user expects route mode, check the kill switch (file and GPO), `MaxMode`, the authorisation `validUntilUtc` and each exception window against the change ticket. |
| `ROUTE_CONFLICT` | A route owned by the agent was removed or refused by something else, or the OS denied the write. Changes are suspended (`Blocked`). | Section 5.1. Escalate to the network engineer; do not retry by hand. |
| `ENFORCEMENT_SUSPECTED` | Same latch, with a timing pattern suggesting the VPN client removed the route or ended the session after the apply. This is a hypothesis, not proof. | Section 5.1. Escalate to the network engineer and to the company Y VPN contact; keep the report and journal. |
| `PROXY_UNAVAILABLE` | A probe through the explicit browser proxy failed (proxy unreachable, refused, or authentication failed). | Compare `ntm edge` (policy state) and `ntm probe` for the proxy target. Check the proxy server side ([reference config](reference/squid-x-proxy.conf.example)) and ACLs. If the proxy pilot must stop, use revocation step 2. |
| `DNS_FAILURE` | A probe could not resolve a name. | Check the resolver the adapter uses and the DNS suffix; compare with `ntm probe` and `ntm route <ip>`. Do not change NRPT, firewall or Ivanti DNS; DNS changes need IT review. |
| `ROLLBACK_INCOMPLETE` | Owned routes could not all be removed, or the agent's state is not trustworthy (`Degraded`). | Section 5.2. Escalate to the endpoint admin; open an incident; stop the rollout. |

## 4. Collecting a support report

Use the least invasive source that answers the question. Reports and CLI output contain network details of the PC; send them only
through the approved help-desk channel.

1. **UI export** (preferred). Open the tray icon, **Supporto**, **Esporta report**, save the JSON. It contains the status, a
   snapshot summary, up to 200 recent events and the probe results; addresses and host names are masked by the sanitizer (IPv4/IPv6
   truncated, MAC addresses, SIDs, user and domain names, URL queries and secrets redacted). It is built from data already held by
   the service and does not probe the network. The UI has no admin function. Each before/after-VPN difference carries an
   `attribution` (UI column **Origine**): `ExpectedVpnChange` (on a VPN candidate interface), `PhysicalChanged` (on an interface
   with a gateway) or `Unattributed`. Background noise (loopback, multicast, filter modules) is left out.
2. **CLI** (`ntm`, read-only, no elevation needed for most verbs). Output is UTF-8 JSON on stdout; errors are
   `{"ok":false,"code":"...","message":"..."}` on stderr. Exit codes: 0 OK, 1 negative domain result, 2 usage, 3 input or I/O,
   4 internal.

   | Command | Use |
   |---|---|
   | `ntm snapshot --out snapshot.json` | Interfaces, addresses, DNS, routes, NRPT, VPN signals. Exit 1 if the inventory is incomplete. Run once before and once after reproducing the problem. |
   | `ntm diff before.json after.json` | Differences between two snapshots (exit 0 only if there is none); use it for before/after VPN. |
   | `ntm route <ip>` | Which interface and next hop the OS would pick for an IP, with the agreement between the agent's own selection and the native best-route query. |
   | `ntm validate-policy <file>` | Validates a policy file offline (reads it unprotected, so it can never write routes); prints validity, policy ID, revision, effective mode and issues. |
   | `ntm probe [--id <id>]...` | Runs the policy's approved probe targets sequentially in the **user** context (service-context targets are skipped). Uses the installed `policy.json`, so run it from a session that can read the data folder. The kill switch does not block diagnostics. |
   | `ntm edge` | Edge policy report for machine and current user (proxy mode, conflicts between `ProxySettings` and legacy proxy values). |
   | `ntm --version` | Agent version for the ticket. |

   CLI output is the raw local inventory (the CLI has no sanitizer option in the MVP). Treat it as confidential.
3. **Collection script**, when the agent or CLI is not usable:
   `scripts/Collect-NtmDiagnostics.ps1 -OutputPath <new folder> [-ApprovedIp <ip>] [-ApprovedHost <host>]`
   ([script](../scripts/Collect-NtmDiagnostics.ps1)). It only runs read-only cmdlets (adapters, IP configuration, IPv4/IPv6 routes of
   the active store, DNS servers, effective NRPT, `route print`), writes one `.txt`/`.json` per command plus `manifest.json`, and
   refuses a non-empty output folder. `Find-NetRoute` and `Test-NetConnection` run only if you pass an IT-approved IP or host. The
   manifest records no user name or computer name, and the local computer name that the cmdlets report (`ServerName`,
   `SystemName`, `ComputerName`) is replaced by `<COMPUTER>` in every file; the other values (addresses, routes, DNS servers)
   are not masked, so treat the folder as confidential. Run it as signed per organisation policy and do not change the
   execution policy for it.
4. **Logs and journal** for incidents: copy `logs\*.jsonl`, `state\journal.jsonl` and `state\service-state.json` (read-only copy; do
   not edit or delete the originals). Include the `Application` log entries of provider `NetworkTrafficManager`.

A report with `Truncated` set was cut to the size limits (200 events, 64 interfaces); ask for the JSONL logs if the missing part
matters.

## 5. Blocked, Degraded and ROLLBACK_INCOMPLETE

### 5.1 Blocked (`ROUTE_CONFLICT`, `ENFORCEMENT_SUSPECTED`)

Cause: an owned route was removed externally on two consecutive checks, the VPN session ended shortly after an apply, the OS denied
the write (expected under the default virtual service account, which has no route-write right), or an apply failed verification and
was rolled back.

Behaviour (decision, not a fault):

- A **no-retry latch** is recorded in the route journal for the pair (`policyId`, `revision`). The agent never re-applies for that
  pair, through network changes, VPN reconnects, sleep/resume and service restarts.
- The latch is cleared **only when a higher revision of the policy is accepted**. Event 1200 then reports `latchCleared`.
- Revocation still works while latched: a kill switch, an invalid or expired policy, or a closed gate removes any routes the agent
  still owns (T19). Routes the agent owns are never left behind by design.

Actions:

1. Collect a support report (section 4) and keep the journal and the logs.
2. The network engineer reviews the evidence with the company Y VPN contact. Do not work around the latch by editing the journal or
   the state file.
3. To retry, the policy owner publishes a **higher revision** after the cause is understood; to stand down, set the kill switch.
4. If the cause is the OS denying route writes under `NT SERVICE\NetworkTrafficManager`, either keep diagnostics-only or reinstall
   with `SERVICEACCOUNT=LocalSystem` on G0 pilot PCs only ([DEPLOYMENT](DEPLOYMENT.md)).

### 5.2 Degraded and ROLLBACK_INCOMPLETE

Cause (any of): a rollback did not finish inside its budget or a delete failed; the journal or `service-state.json` is corrupt,
unreadable or has an undecodable line; recovery after a restart found a route it
cannot attribute to the agent (ambiguous ownership); the data folder ACL is unsafe; the pipe name is held by another listener. In `Degraded` the agent performs **no new route writes** and
**never deletes a route it cannot prove it owns**. `Degraded` is derived again at every start (it is not stored), so a restart only
clears it if recovery then finds the state clean.

Actions:

1. Read events 1302 and 1401 and the `remaining` / `reason` context. Collect a support report and copy the journal.
2. Set the kill switch (section 7, step 1) so the agent attempts a full rollback of what it owns, then `Restart-Service
   NetworkTrafficManager` (the stop path rolls back with a 10 s budget; whatever is left stays in the journal for the next start).
3. Compare `ntm snapshot` with the journal: for each owned route still present (same prefix, interface and next hop as a journal
   entry), the endpoint admin may remove that one route under change control. Routes are written to the ActiveStore only, so they
   also disappear at reboot. Never remove a route that is not in the journal, and never one that belongs to Ivanti.
4. `STATE_CORRUPT`: the agent does not repair or delete its files. Stop the service, keep a copy of the corrupt file for the
   incident and escalate to the endpoint admin. A corrupt `service-state.json` is reset as in 5.3; a corrupt journal is never
   hand-edited, and the decision on it belongs to the incident owner.
5. If the rollback stays incomplete, **open an incident and stop the rollout** (revocation step 5). Do not reinstall over a
   machine that still owns routes without a recorded decision.

### 5.3 Resetting the accepted revision (admin only)

`state\service-state.json` stores the last accepted `policyId` and `revision` and prevents downgrade and replay. The service rejects
a lower revision and a different `policyId` (event 1201); this is fail-closed by design and there is no override in the policy file,
the CLI or the UI. The only way back to a lower revision or a new `policyId` is an administrator resetting the file:

1. Record the reason and approval in the change ticket. This removes downgrade protection for that PC.
2. Set the kill switch, wait for event 1400, stop the service.
3. Rename `state\service-state.json` (keep the copy), start the service. The next valid policy is accepted as the new baseline
   (event 1200).
4. Remove the kill switch only when the change ticket allows route mode again.

The route journal is separate and is not reset by this step.

## 6. Logs, journal and retention

### 6.1 Audit logs

- Location `logs\ntm-yyyyMMdd.jsonl` (`ntm-yyyyMMdd.NNN.jsonl` for further files of the same day), JSON lines, flushed per record.
- Roll by day and when a file would exceed `logging.maxLocalLogMiB` (default **50 MiB**).
- Delete files older than `logging.retentionDays` (default **30 days**) at service start and at each roll. Policy values are clamped
  to 1-365 days and 1-500 MiB.
- Total quota **500 MiB**; when exceeded, the oldest file goes first. Not policy-configurable.
- Only the service writes `logs\`; users have no access. It is the only place that records the caller identity (`callerSid`,
  `sessionId`, `clientPid`) of a denied IPC attempt (event 1600); the Event Log never does. Nothing is sent to any cloud service. Forwarding is optional, through
  Windows Event Forwarding to the SIEM of company X, on provider and ID.

### 6.2 State files

| File | Content | Operator rule |
|---|---|---|
| `state\journal.jsonl` | Append-only record of every route the agent adds or removes, batches, ownership, latch (`ConflictLatched`, `LatchCleared`) | Read-only evidence. Never edit or delete (the only exception is the rename in 6.4); there is no compaction in the MVP. An undecodable line, an insecure ACL or an unavailable journal makes the agent `Degraded`; a half-written last line (torn tail) is tolerated. Size limits: new add intents (`BatchStarted`, `AddIntent`) are refused from **8 MiB** (`JOURNAL_FULL`: the apply is refused, no route is added, event 1302 `ROUTE_GUARD_REFUSED`, status `ROLLBACK_INCOMPLETE`; the journal itself stays healthy); removal and rollback records are always accepted up to **9 MiB**, which is also the read limit (a larger file is read as unavailable). See 6.4. Keep it for the retention period of the incident. |
| `state\service-state.json` | `{schemaVersion, accepted:{policyId, revision, contentSha256, acceptedUtc}}` | Reset only as in 5.3. Corrupt or unknown members give `STATE_CORRUPT`; the service never deletes it. |
| `policy.json` | The delivered policy | Replaced atomically by GPP; the service only reads it, and re-reads on a 5-minute poll or at restart. |

### 6.3 Reading the journal to confirm owned routes

Open `state\journal.jsonl` read-only. Records are one JSON object per line with a kind: `BatchStarted`, `AddIntent`,
`AddResult`, `DeleteIntent`, `DeleteResult`, `BatchCommitted`, `BatchRolledBack`, `OwnershipReleased`, `ConflictLatched`,
`LatchCleared`. A route is owned from its successful add until a successful delete or an `OwnershipReleased` record (for example
the interface disappeared, or the route is gone after a reboot); an add with no later delete or release is still owned. After a kill switch, revocation, stop or upgrade
you expect event 1400 and no owned route left. The UI "Policy" screen shows the exception IDs read-only; the prefixes are in the
journal and in `ntm snapshot`.

### 6.4 Journal size limits and a full journal

The journal has no compaction in the MVP, so it only grows. The limits are fixed in the service:

| Size of `state\journal.jsonl` | Behaviour |
|---|---|
| below 8 MiB | Normal. |
| from 8 MiB | New add intents (`BatchStarted`, `AddIntent`) are refused with `JOURNAL_FULL` before anything is written. The apply is refused, no route is added, event 1302 `ROUTE_GUARD_REFUSED` is written and the status shows `ROLLBACK_INCOMPLETE`; owned routes can still be rolled back. Archive the journal as described below. |
| up to 9 MiB | Every other record, above all the removal and rollback records (`DeleteIntent`, `DeleteResult`, `BatchRolledBack`, `OwnershipReleased`, `LatchCleared`), is still accepted, so the kill switch, a revocation or a service stop can still remove the routes the agent owns. |
| above 9 MiB | Read limit: the journal is read as unavailable and the agent stays `Degraded`. |

Reaching 8 MiB means tens of thousands of records and is not normal use. Look for the cause (repeated apply and rollback cycles, a
policy that keeps changing) before acting. Procedure, under change control and with the incident owner's approval:

1. Collect a support report (section 4) and make a read-only copy of `state\journal.jsonl`, `state\service-state.json` and `logs\*.jsonl`
   into the evidence store.
2. Set the kill switch (section 7, step 1) and wait for event 1400, then confirm with section 6.3 and `ntm snapshot` that no owned
   route is left: every add has a removal or release record, and no exception prefix is in the table. If event 1401 or an owned route
   remains, stop here and follow 5.2; do not touch the journal.
3. Read the journal for `ConflictLatched` with no later `LatchCleared`. If a latch is active, stop here and follow 5.1: a new journal
   would forget the no-retry latch.
4. Only when steps 2 and 3 are clean: stop the service, **rename** `state\journal.jsonl` (never delete or edit it) and keep the renamed
   file as evidence, then start the service. It begins with an empty journal; the accepted revision in `service-state.json` is
   unchanged, so downgrade protection stays. If the agent is still `Degraded` after the start, section 5.2 applies.
5. Remove the kill switch only when the change ticket allows route mode again, and record the cause and the size reached.

## 7. Revocation plan (SPEC 14.3)

The five steps below are the SPEC 14.3 text (Italian original, verbatim), each followed by the operational procedure. The kill
switch of the agent revokes the agent's own route exceptions only: it does **not** revoke Edge/proxy policies that are already
applied (step 4).

Follow the steps in order; each one ends with a verification.

### Step 1

> 1. Passare l'agente a diagnostica / kill switch e revocare le proprie eccezioni, verificando il journal.

Switch the agent to diagnostics / kill switch, and revoke its own exceptions, verifying the journal.

1. Set the GPO value `HKLM\SOFTWARE\Policies\CompanyX\NetworkTrafficManager\KillSwitch` = 1 (DWORD) with the ADMX in
   [`policies/admx/CompanyX.NetworkTrafficManager.admx`](../policies/admx/CompanyX.NetworkTrafficManager.admx). It is ORed with the
   file `killSwitch`. Optionally also set `MaxMode` = `DiagnosticsOnly`. If the policy file can be redelivered quickly, publish a
   higher revision with `mode` `DiagnosticsOnly` and `killSwitch` true as well.
2. Make it effective: `gpupdate /force` on the PC, then either wait for the next policy poll (5 minutes) or restart the service
   (`Restart-Service NetworkTrafficManager`; the stop path rolls back owned routes with a 10 s budget, and a start with the kill
   switch writes nothing).
3. Verify: event 1200/1201 for the new state, event **1400** (`ROLLBACK_COMPLETED`) or none if no route was owned, no 1301 after
   it, state `Monitoring` and code `NO_APPROVAL` in the UI.
4. Verify the journal (6.3): every route applied has a removal record; `ntm snapshot` shows none of the exception prefixes
   pointing at the pilot next hop. Routes of Ivanti and pre-existing routes must be unchanged: compare with the earlier
   `ntm snapshot` using `ntm diff`.
5. If event **1401** appears instead, stop here and go to step 5 (incident).

### Step 2

> 2. Se il pilota proxy va disattivato, rimuovere o sostituire esplicitamente la GPO proxy con quella precedente; verificare che nessuna configurazione residua imponga il proxy. Gestire valori tattooed se si usano GPP.

If the proxy pilot is to be deactivated, explicitly remove or replace the proxy GPO with the previous one; verify that no residual
configuration still forces the proxy. Handle tattooed values if GPP is used.

1. In the **separate Edge GPO** (it has its own targeting and rollback), either unlink/disable it or replace it with the previous
   GPO. Revert every setting of the pilot, not only the proxy: `ProxySettings`, QUIC, DNS-over-HTTPS mode and WebRTC IP handling
   (see the [Edge example](../policies/edge/edge-proxysettings.example.json) and [ADR-005](adr/ADR-005-explicit-browser-proxy.md)).
2. Tattooing: values written by ADMX-backed Edge policies live under `HKLM\SOFTWARE\Policies\Microsoft\Edge` and are cleared when
   the GPO no longer applies. Values written through **Group Policy Preferences** registry items stay after the GPO is removed
   unless the item used "Remove this item when it is no longer applied" or you ship an explicit Delete item. Remove those values
   explicitly.
3. Refresh and verify on a sample PC, then on the pilot group: `gpupdate /force`, `gpresult /h report.html`, `edge://policy`
   (Reload policies) in the browser, and `ntm edge` (machine and user reports, no `ProxySettings` / legacy proxy value left, no
   `CONFLICT`). The user-level (HKCU) report is part of the same command.
4. Confirm that browsing no longer depends on the proxy for a pilot user and that Y services are unaffected (step 3 health check).

### Step 3

> 3. Aggiornare/disinstallare MSI tramite canale amministrativo; non rimuovere route preesistenti o Ivanti. Verifica di salute Y prima e dopo.

Update/uninstall the MSI through the administrative channel; do not remove pre-existing or Ivanti routes. Y health check before and after.

1. **Before**: record the Y health state with the UI diagnostics or `ntm probe` for the Y targets, and take `ntm snapshot --out
   before.json`.
2. Deploy the change only through the administrative channel (the computer GPO "Software installation" assignment or the
   company endpoint tool; no manual per-user install; no `AlwaysInstallElevated`). For an upgrade, publish the new MSI version; for
   removal, remove the assignment or uninstall centrally. Details in [DEPLOYMENT](DEPLOYMENT.md).
3. On stop (upgrade restart or uninstall) the service rolls back the routes it owns with a **10 s budget** and writes 1400, or
   1401 and leaves the remainder in the journal (T20). The package never deletes Ivanti or pre-existing routes.
4. **After**: `Get-Service NetworkTrafficManager`, event 1000 `SERVICE_STARTED` (upgrade) or `SERVICE_STOPPED` (removal), the
   expected version in the UI Support page or `ntm --version`, the Y health state again, and `ntm snapshot --out after.json` with
   `ntm diff before.json after.json`: the only expected differences are the removed agent routes. Any difference in Ivanti
   adapters, routes or DNS is a stop-and-escalate condition.
5. For an upgrade the policy stays in place and `state\service-state.json` is kept, so the accepted revision survives; a revision
   downgrade is still rejected.

### Step 4

> 4. Se il DC non è raggiungibile, la scadenza della policy dell'agente limita le modifiche endpoint; per il proxy definire revoca lato server/ACL e procedura di ripristino amministrativa. La sola kill switch dell'agente non revoca le policy Edge già applicate.

If the DC is unreachable, the expiry of the agent's policy bounds endpoint changes; for the proxy define server-side/ACL revocation
and an administrative recovery procedure. The agent's kill switch alone does not revoke Edge policies already applied.

1. **Agent**: without a DC no GPO refresh arrives, but the policy carries a hard bound. When `authorization.validUntilUtc` or an
   exception `validUntilUtc` passes, the service rolls the affected routes back by itself and returns to `Monitoring`
   (event 1201 `POLICY_EXPIRED`, then 1400). Keep these validity windows short on pilots so that "DC unreachable" is bounded by
   design. A PC that is offline also does not run the route module without the VPN gate.
2. **Proxy, server side**: revoke at the proxy by ACL, not on the endpoints: in the proxy configuration remove the pilot client
   range from the allowed clients and keep `http_access deny all` last (see the
   [reference configuration](reference/squid-x-proxy.conf.example)), or disable the proxy listener. Clients that still have the
   Edge policy then fail closed at the proxy instead of reaching destinations.
3. **Administrative recovery on the endpoint** when the DC stays unreachable: a local administrator removes the Edge
   `ProxySettings` values under `HKLM\SOFTWARE\Policies\Microsoft\Edge` through the company endpoint tool (or hands-on), then
   verifies with `edge://policy` and `ntm edge`. Record every PC touched.
4. When the DC is back, complete step 2 properly so the policy and the endpoint state agree.

### Step 5

> 5. Conservare report e journal essenziali secondo retention. Se il rollback è incompleto, aprire incidente e interrompere rollout.

Keep the essential reports and journal according to retention. If the rollback is incomplete, open an incident and stop the rollout.

1. Before any uninstall, upgrade or cleanup, copy `state\journal.jsonl`, `state\service-state.json` and the `logs\*.jsonl` files to
   the incident record, together with the UI export and the before/after `ntm snapshot` files. Local logs rotate (30 days, 500 MiB),
   so copy within the window.
2. The rollback is **incomplete** when event 1401 is present, the code is `ROLLBACK_INCOMPLETE`, the journal still shows an owned
   route after the stop, or `ntm diff` shows agent routes that remain. In that case:
   - open an incident with the collected evidence;
   - **stop the rollout** (pause the pilot group GPO assignment, do not widen the target group, do not upgrade other PCs);
   - handle the PC as in 5.2.
3. A complete rollback (event 1400, journal consistent, `ntm diff` clean) is recorded in the change ticket, and the evidence is kept
   for the retention period decided by company X.

## 8. Upgrade and uninstall checklist (T20, FR-14)

| Step | Check |
|---|---|
| Plan | Pilot group first; kill switch set before the change when the PC owns routes; Y health baseline taken (section 7, step 3). |
| Run | Central MSI assignment only. Expect the service to stop, roll back owned routes within 10 s, and restart after an upgrade. Non-crash service failures do not trigger Windows recovery unless the `failureflag` setting was applied as described in [DEPLOYMENT](DEPLOYMENT.md). |
| Verify | Events 1000 and 1400 (or 1401); journal consistent; Ivanti adapters, routes and DNS unchanged (`ntm diff`); Y health unchanged; accepted revision unchanged. |
| Uninstall | Same as an upgrade, then confirm that no owned route remains and that the GPO objects of the pilot are retired separately (policy file, ADMX values, Edge GPO). Keep the evidence from section 7, step 5. |
| Roll back the upgrade | Redeploy the previous MSI through the same channel. A lower policy revision is still rejected; see 5.3 only if an admin decides to reset it. |

## 9. Deferred items

These are documented, not built in the MVP, so do not expect them in the UI, CLI or reports: effective NRPT through CIM (the agent
reads group-policy and local NRPT), a probe that queries a specific DNS server directly, proxy credentials for probes, a CLI
`--sanitize` option, role-based unmasking, tray balloons, a CLI `reload-policy` verb, and journal compaction. After a policy change
the agent picks the file up on its 5-minute poll or at service restart.
