# Threat model

Scope: NetworkTrafficManager (placeholder organisation CompanyX), a Windows 11 network-diagnostics agent made of a privileged Windows
Service (`NetworkTrafficManager.Service.exe`, project `Ntm.Service`), a tray UI (`NetworkTrafficManager.UI.exe`, `Ntm.Ui`), a read-only
CLI (`ntm.exe`, `Ntm.Cli`), a pure domain library (`Ntm.Core`), Windows adapters (`Ntm.Windows`), the IPC contract (`Ntm.Contracts`) and
the MSI / GPO deliverables. The product specification is [docs/SPECIFICATION.md](SPECIFICATION.md) (Italian original); section numbers below refer to it.

This document describes the controls as designed and built, and which tests exercise them. It is a design aid for review, not a
guarantee: it claims no security, protection or certification outcome. Items that cannot be proven by the automated suite are listed
as residual risks (section 6) and must be closed by a lab run or by a named owner.

Related reading: [README](../README.md), [deployment guide](DEPLOYMENT.md), [operations runbook](OPERATIONS-RUNBOOK.md) and the ADRs
([ADR-002 UI/service separation](adr/ADR-002-ui-service-separation-local-ipc.md),
[ADR-003 DiagnosticsOnly default and kill switch](adr/ADR-003-diagnostics-only-default-kill-switch.md),
[ADR-004 approved routes behind G0](adr/ADR-004-approved-routes-g0-gated.md),
[ADR-006 no WFP driver](adr/ADR-006-no-wfp-driver-in-mvp.md),
[ADR-007 MSI/GPO per-machine distribution](adr/ADR-007-msi-gpo-per-machine-distribution.md)).

## 1. Security posture in one paragraph

The default mode is `DiagnosticsOnly`: the service observes (adapters, routes, DNS/NRPT, VPN state, probes) and never writes the route
table. The approved-route module is IPv4 only, never installs a default or catch-all route, and stays inert unless every G0 condition
holds at the moment of the write: a validated policy in `ApprovedRoutes` mode, the GPO cap `MaxMode=ApprovedRoutes`, no kill switch, a
valid authorization window, a stable Connected VPN, a confirmed corporate network identity, a healthy journal and no conflict latch.
There is no WFP filter, no kernel driver, no TCP listener, no cloud telemetry and no PowerShell execution from product code. The only
local control surface is one named pipe with an explicit DACL and a fixed, allowlisted set of operations.

## 2. Assets

| Id | Asset | Why it matters | Where it lives |
|---|---|---|---|
| A1 | Host routing table and the routes the agent owns | A wrong write could break VPN-enforced access to service Y or open a path around the VPN. | OS route table; ownership recorded in `state\journal.jsonl` |
| A2 | Policy (`policy.json`) and GPO values (`KillSwitch`, `MaxMode`) | They are the only authority for any change. | `%ProgramData%\CompanyX\NetworkTrafficManager\policy.json`; `HKLM\SOFTWARE\Policies\CompanyX\NetworkTrafficManager` |
| A3 | Journal, accepted-revision state and audit logs | Recovery and rollback decisions depend on them; logs may contain addresses and identities. | `state\journal.jsonl`, `state\service-state.json`, `logs\`; Application Event Log |
| A4 | Service binaries, installer and update channel | Code running as the service account. | `%ProgramFiles%\CompanyX\NetworkTrafficManager\`; MSI on a read-only share |
| A5 | Service privileges (virtual account by default, LocalSystem for G0 route pilots) | Anything reachable through the service runs with these rights. | Windows Service Control Manager |
| A6 | User-visible diagnostic data (status, snapshot summary, report) | Addresses, hosts and identities are potentially sensitive and per-user. | In memory in the service; report written by the UI on user action |
| A7 | Availability of corporate services X and Y | The product exists to diagnose them; it must not degrade them. | Network |

## 3. Actors

| Id | Actor | Capability assumed |
|---|---|---|
| U1 | Standard interactive user (employee) | Runs the UI and the CLI, can run any local process as themselves, can try to talk to the pipe directly. |
| U2 | Malicious local process under the same or another user | Can try to squat the pipe name, send malformed frames, flood the pipe, race on files it can write. |
| U3 | Remote host on the LAN or Internet | Can try to reach the pipe over SMB or any listening port of the endpoint. |
| U4 | Local administrator / IT operator | Trusted for policy and GPO; mistakes (wrong policy, wrong ACL) are in scope, deliberate abuse is not. |
| U5 | Network-level attacker (untrusted Wi-Fi, DNS spoofing) | Can present a network that looks like the corporate one or forge DNS answers. |
| U6 | Supply-chain attacker | Can try to substitute the MSI, a binary or a dependency. |
| U7 | VPN client (Ivanti) enforcement logic | Not an attacker, but it may remove or deny routes; the agent must not fight it. |

## 4. Trust boundaries

| Id | Boundary | Crossing data | Rule |
|---|---|---|---|
| B1 | User <-> UI (per session, `asInvoker`, no UAC) | Clicks, report save path chosen in a save dialog | The UI has no free-text host, path or command input and holds no privilege. It references only `Ntm.Contracts`. |
| B2 | UI/CLI <-> named pipe <-> service (Session 0) | Length-prefixed JSON frames on `\\.\pipe\CompanyX.NetworkTrafficManager.v1` | The pipe name is not a secret. Identity comes only from the Windows token of the connection; nothing in the payload is trusted. The UI authenticates the server before sending a byte. |
| B3 | Service <-> OS route table | IP Helper calls (`CreateIpForwardEntry2` / `DeleteIpForwardEntry2`) | Only the owned-route executor reaches the writer, only after a fresh G0 evaluation, only for keys recorded in the journal. |
| B4 | GPO / file policy <-> service | `policy.json` bytes, `KillSwitch`, `MaxMode` | The file is read only through the protected reader (path, reparse, final-path and ACL checks). The registry can only restrict (kill switch ORed, mode capped). There is no policy-path override. |
| B5 | MSI supply chain -> endpoint | MSI, binaries, dependencies | Signed binaries and MSI, SBOM, vulnerable-package scan in CI, per-machine distribution by IT (GPO software installation). |
| B6 | Service <-> network probes | DNS, TCP and HTTPS probes to hosts named in the validated policy | Strict TLS, no credentials, no redirects, no cookies; destinations come from policy only. |

## 5. STRIDE analysis

### 5.1 Specification 13.1 threats mapped to controls

The first column is the threat list of the specification, in order. "Verified by" names the test id of the acceptance matrix (section
17.1 of the specification) and the test projects that carry the checks. Test class names are the planned file names of the
corresponding slices.

| # | Threat (spec 13.1) | STRIDE | Control as built | Verified by |
|---|---|---|---|---|
| 1 | Standard user gains privileges through the service | E | Fixed allowlist of five user operations plus `ReloadPolicy`; operation is a closed enum, unknown values map to `UNKNOWN_OPERATION`; the request schema has no host, path, URL, script, user, PID or role member; probe ids must match `^[A-Za-z][A-Za-z0-9_-]{0,63}\z` and be in the policy; `ReloadPolicy` requires the caller token to be a member of the admin group (UAC-filtered tokens count as non-admin) and is not reachable from the UI client interface; the pipe DACL grants clients ReadWrite only; the handler answers from cached state and does no network I/O. | T14: `Ntm.Contracts.Tests` (JsonStrictnessTests, RequestValidatorTests, ContractShapeTests, FrameCodecTests); `Ntm.Ipc.SecurityTests` (IpcDispatcherTests, MalformedInputTests, AuthorizationTests, RateLimitPipeTests); `Ntm.Service.Tests` (IpcRequestHandlerTests); `Ntm.Ui.Tests` (XamlStaticChecksTests: no TextBox or editable ComboBox) |
| 2 | Tampering with binaries, policy or journal | T | Per-machine MSI under Program Files; ProgramData data directory with a protected DACL (SYSTEM and Administrators full, service SID restricted, no write for Users); the service re-verifies the `state` and `logs` directories at startup and refuses route writes (Degraded) if they are insecure or reparse points; policy read through `SecureFileReader` Protected mode: fully qualified path under the trusted root, no reparse ancestor, single handle, `GetFinalPathNameByHandleW` equals the requested path, size 1 byte to 256 KiB, owner and ACL of file and parent checked on the same handle; the journal is append-only, write-through, sole-writer, verified directory before each append, never truncated by the adapter; the accepted revision is stored in `service-state.json` with atomic replace and strict parsing. | T22: `Ntm.Windows.IntegrationTests` (AclInspectorTests, SecureFileReaderTests, FilePolicySourceTests, JsonlRouteJournalTests); `Ntm.Core.Tests` (OwnershipLedgerTests, ExecutorRecoveryTests, PolicyLoaderTests); `Ntm.Service.Tests` (StartupTests, ServiceStateFileTests, DataDirectoryGuardTests); `Ntm.Deployment.Tests` (MsiTests, DACL rows) |
| 3 | Modification of VPN policy or of the Y path | T, D | The policy validator and the route planner share one rule set (`RouteSafety`): IPv4 only, prefix length at least /8 (so no /0 and no /1 half-default pair), no overlap with the reserved ranges (`0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`), no overlap with any protected prefix (service Y), no exception that covers a DNS server or gateway of a VPN interface or any NRPT server; ownership of pre-existing identical routes is never taken; an owned key that disappears latches `Blocked` with no automatic re-add in that policy revision; kill switch, invalid or expired policy and gate closure roll back owned routes only; the native writer builder re-checks family, prefix length and interface; the agent never changes DNS, firewall, IP forwarding, ICS/NAT or the Ivanti profile. | T03, T05, T06, T07, T19: `Ntm.Core.Tests` (RoutePlannerSafetyTests, ExecutorApplyTests, ExecutorRollbackTests, property test "no path creates a default route"); `Ntm.Windows.IntegrationTests` (RouteRowBuilderTests, ReadOnlyGuardTests); `Ntm.Service.Tests` (ConflictNoRetryTests, KillSwitchAndExpiryTests) |
| 4 | Proxy abused as a relay or to reach sensitive networks | S, E | Out of the endpoint agent: the proxy is server-side infrastructure. The reference configuration is deny-by-default with authentication, `CONNECT` limited to TLS ports, blocked internal networks, no `ssl_bump`, no query logging and `http_access deny all` last. The agent only reports Edge/WinHTTP proxy configuration read-only and probes the proxy as a plain client without credentials. | T16 (lab, proxy side). `Ntm.Deployment.Tests` (ReferenceConfigTests on `docs/reference/squid-x-proxy.conf.example`); see [ADR-005](adr/ADR-005-explicit-browser-proxy.md) |
| 5 | Exfiltration from Y to X or the Internet | I | The agent has no data path: no relay, no tunnel, no listener. Probes carry no payload (TCP connect and close, HTTPS GET with headers read only) and target only hosts in the validated policy. Existing DLP/EDR controls are untouched and no EDR exclusion is requested. Segregation of X and Y remains an X/Y and network-team control. | Design review; `Ntm.Windows.IntegrationTests` (StrictTlsSourceGuardTests, LoopbackProbeTests); network and DLP validation is outside the automated suite |
| 6 | DNS rebinding, forged names or addresses | S | Probes resolve through the OS resolver and evaluate the actual addresses against the policy; route exceptions are CIDR based (no host names); HTTPS probes use the default strict validation: no validation callback, revocation checking online, no redirects, no cookies, no credentials; a probe whose target context differs from the runner context is refused. | `Ntm.Windows.IntegrationTests` (StrictTlsSourceGuardTests, ProbeFailureClassifierTests); `Ntm.Core.Tests` (ProbeEvaluatorTests) |
| 7 | Untrusted network identified as X | S | Network identity requires NLM `DomainAuthenticated` on a non-tunnel adapter, a DNS suffix match and a gateway inside the expected prefixes; unknown networks never open the gate; the VPN assessment is a separate input and must be stable (two equal assessments); every condition re-evaluated immediately before the write; identity loss closes the gate and rolls back owned routes. | T01, T03, T08, T09: `Ntm.Core.Tests` (NetworkIdentityEvaluatorTests, ModeAndGateEdgeTests, G0 gate tests); `Ntm.Service.Tests` (NetworkChangeTests, PowerAndRestartTests) |
| 8 | Crash during a change | D, T | Journal-before-write: an intent record is flushed to disk before every route write; the executor refuses to write when the append fails; ownership is derived from the journal (intent plus result); startup recovery rolls back an uncommitted batch, releases owned routes that are gone after a reboot, and goes `Degraded` without deleting anything when ownership is ambiguous (sequence gap, result without intent, corrupt journal, present route with only an intent); routes are rolled back on service stop and uninstall within a 10 s budget; the service never deletes a key it does not own. | T10, T22: `Ntm.Core.Tests` (OwnershipLedgerTests, ExecutorRecoveryTests, JournalCodecTests); `Ntm.Windows.IntegrationTests` (JsonlRouteJournalTests); `Ntm.Service.Tests` (StartupTests, PowerAndRestartTests) |
| 9 | Compromised update | T | Signed binaries and MSI (signing is a release-pipeline step with the CompanyX code-signing certificate, never in the repository); CycloneDX SBOM and a vulnerable-package gate in CI; per-machine MSI delivered by GPO software installation from a read-only share; `NuGet` versions pinned centrally; no self-update mechanism in the agent; verification steps (`Get-AuthenticodeSignature`, `sc qc`) in the deployment guide. | `Ntm.Deployment.Tests` (MsiTests); CI workflow `.github/workflows/ci.yml` (SBOM, vulnerability scan); release signing is verified by IT per [DEPLOYMENT](DEPLOYMENT.md) |
| 10 | Report containing sensitive data | I | One `Sanitizer` for every caller: IPv4 reduced to `a.b.x.x`, IPv6 to its /32, hosts to the last two labels, MAC addresses, SIDs, user and UPN identities, passwords and query strings redacted, redaction fails closed on a regex timeout; the IPC responses are built from sanitized mappers; the recent-events ring keeps only a user-visible projection (no caller SID, prefix, interface GUID or exception type); exception text never goes on the wire; the report is built in memory per call, never cached per user, and written to disk only by the UI process under the user's own account via a save dialog (UTF-8, temp file then move); audit records carry no request content, tokens, cookies or query strings. | T23: `Ntm.Core.Tests` (SanitizerTests, SanitizerLeakTests); `Ntm.Service.Tests` (RecentEventsRingTests, OutboundLeakTests, DiagnosticReportBuilderTests); `Ntm.Ui.Tests` (ReportFileWriterTests, SupportViewModelTests) |

### 5.2 Named pipe and IPC (acceptance tests T14, T15, T23)

| Threat | STRIDE | Control as built | Verified by |
|---|---|---|---|
| Remote access to the pipe (T15) | S, E | Every pipe instance is created with `CreateNamedPipeW` and `PIPE_REJECT_REMOTE_CLIENTS`; the DACL denies NETWORK (S-1-5-2) and Anonymous (S-1-5-7); there is no TCP listener anywhere in the service. | T15: `Ntm.Ipc.SecurityTests` (PipeInstanceFactoryTests: flag on every create; PipeSecurityFactoryTests: exact ACEs; RemoteRejectionTests: SMB loopback with a positive control, skipped rather than passed if the control fails) |
| Pipe squatting by a local process | S | The very first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`; failure raises `ListenerSquatted` (Event 1600, Degraded) and is retried with backoff, never with a weaker create; exactly one listening instance exists at all times so the name is never free; the owner of the pipe is the service identity. | T14: `Ntm.Ipc.SecurityTests` (SquattingTests: squatted name never served, second server with the same name fails) |
| Fake server presented to the UI | S, I | The client connects to `.` only, with Identification impersonation level (never Impersonation or Delegation), and verifies server authenticity before sending any byte: server in session 0, service `NetworkTrafficManager` running with the same PID as the pipe server, quoted fully-qualified binary path under `%ProgramFiles%\CompanyX\NetworkTrafficManager\`, StartName `LocalSystem` or `NT SERVICE\NetworkTrafficManager`, pipe owner S-1-5-18 or the service SID; any missing fact is a rejection; the check repeats on every connection (covers PID reuse). | T14: `Ntm.Ipc.SecurityTests` (ServerAuthenticityRulesTests, ServiceSidTests, ClientAuthenticityTests) |
| Caller impersonation or forged identity in the payload | S, E | The caller is read from the connection: `RunAsClient`, `OpenThreadToken(openAsSelf: true)`, token user SID and session id compared with the pipe client session; anonymous, below-Identification and session-0 callers are rejected; there is no username, PID or role field in the schema; client PID is for audit only. | T14, T23: `Ntm.Ipc.SecurityTests` (CallerIdentityRulesTests, CallerIdentityTests, IpcDispatcherTests: caller comes from the token, the payload cannot set it) |
| Oversized, malformed or hostile frames | T, D | 64 KiB request cap enforced from the length header before allocation, 1 MiB response cap, 5 s deadlines on read, handler and write, strict UTF-8 JSON (no BOM, comments, trailing data, duplicate or unknown members, integer enums, polymorphism), `maxDepth` 16, a mid-frame disconnect does not stop the server. | T14: `Ntm.Contracts.Tests` (FrameCodecTests, JsonStrictnessTests); `Ntm.Ipc.SecurityTests` (MalformedInputTests, TimeoutTests) |
| Flooding or resource exhaustion | D | Token bucket per SID (20, refilled at 2/s), at most 2 concurrent sessions per SID and 8 overall (`BUSY` beyond), per-operation minimum intervals (diagnostics 30 s, export 10 s, reload 30 s), bounded SID table with eviction, one global gate on manual probe runs. | T14, T23: `Ntm.Ipc.SecurityTests` (IpcRateLimiterTests: SIDs are isolated; RateLimitPipeTests; ConcurrencyTests); `Ntm.Service.Tests` (ProbeSchedulerTests, ManualProbeGateTests) |
| Multiple users or session switch (T23) | I, E | Per-SID limits and per-SID session caps; the service keeps no per-user report; the UI is one instance per logon session (`Local\` mutex) and runs as the user; responses are identical sanitized views of device state, with no other user's identity; the exported report is written by the user's own process. | T23: `Ntm.Ipc.SecurityTests` (CallerIdentityTests, ConcurrencyTests); `Ntm.Service.Tests` (RecentEventsRingTests, OutboundLeakTests); `Ntm.Ui.Tests` (ProjectBoundaryTests) |
| Error messages leaking internals | I | Handler faults map to `INTERNAL_ERROR` with no text; echoed `requestId` only when valid; Event Log messages strip NUL and `%` sequences and are capped at 8 KB. | `Ntm.Ipc.SecurityTests` (IpcDispatcherTests: no message leak); `Ntm.Service.Tests` (EventLogSinkTests) |

### 5.3 Policy, state and route write path (acceptance test T22)

| Threat | STRIDE | Control as built | Verified by |
|---|---|---|---|
| Tampered, redirected or oversize policy file | T, E | Protected read (section 5.1 row 2); trust failures become `Untrusted`, not a parse attempt; strict JSON schema plus authoritative C# validator (`additionalProperties: false`, canonical CIDRs, id patterns); a different `policyId` than the last accepted one, or a lower revision, is rejected (fail closed; IT resets `state\service-state.json` to roll back deliberately); rejected policy leaves the service in `Monitoring` with no active operation. | T03, T22: `Ntm.Windows.IntegrationTests` (SecureFileReaderTests, FilePolicySourceTests); `Ntm.Core.Tests` (PolicyParserTests, PolicyValidatorRootTests, PolicyLoaderTests, PolicySchemaTests); `Ntm.Service.Tests` (StartupTests: tampered policy rejected) |
| Policy used to escalate beyond what IT approved | E | Mode is `min(file mode, GPO MaxMode)`; absent or invalid `MaxMode` means `DiagnosticsOnly`; `KillSwitch` (DWORD) is ORed with the file and any value other than 0 or 1 counts as set; the CLI reads policy unprotected and has no apply path; console mode of the service always wires a refusing route writer. | `Ntm.Core.Tests` (ModeResolverTests, ModeAndGateEdgeTests); `Ntm.Windows.IntegrationTests` (AdminRegistrySettingsReaderTests); `Ntm.Service.Tests` (CompositionTests) |
| Corrupt or tampered journal / state file | T, D | Unknown member, sequence gap, result without intent or corrupt line yields `Degraded` (Event 1401), with zero deletes and zero writes; torn tail is tolerated and dropped; state file is replaced atomically and a partial temp file is ignored. | T22: `Ntm.Core.Tests` (OwnershipLedgerTests, ExecutorRecoveryTests); `Ntm.Windows.IntegrationTests` (JsonlRouteJournalTests); `Ntm.Service.Tests` (ServiceStateFileTests, StartupTests) |
| Route write outside approval, or a catch-all | T, E | Defence in depth: the policy validator, `RoutePlanner` and `ApprovedRouteExecutor` share `RouteSafety`; `AuthorizedRoutePlan` has no public constructor and cannot be deserialized; the executor is not resolvable from DI and only `RouteCoordinator` holds it; G0 is re-evaluated at write time (TOCTOU guard); the native writer lives in one file and one class, is constructed in service mode only, and no test constructs it (`ReadOnlyGuardTests`). | T05, T06, T07, T19: `Ntm.Core.Tests` (AuthorizedRoutePlan tests, ExecutorApplyTests, ExecutorRollbackTests); `Ntm.Windows.IntegrationTests` (RouteRowBuilderTests, ReadOnlyGuardTests); `Ntm.Service.Tests` (CompositionTests) |
| Repudiation of a change | R | Every state change, policy decision, plan, applied or rolled-back exception, conflict and IPC denial is an audit record with UTC time, agent version, policy id and revision, correlation id, state, severity and code; Event Log (Application, source `NetworkTrafficManager`, never created by the product) plus rotating JSONL with retention and a total quota; repeated events are rate limited with the suppressed count carried. | `Ntm.Service.Tests` (AuditLogTests, AuditRateLimiterTests, RotatingJsonlWriterTests, EventLogSinkTests) |

### 5.4 Service identity and supply chain

| Threat | STRIDE | Control as built | Verified by |
|---|---|---|---|
| Over-privileged service | E | Default account `NT SERVICE\NetworkTrafficManager` (virtual account); `LocalSystem` only through the MSI property `SERVICEACCOUNT=LocalSystem` for approved G0 route pilots; if the OS denies a route write the result is `Blocked`, never a privilege workaround; the UI is `asInvoker`; no employee is added to Network Configuration Operators or local Administrators. | `Ntm.Deployment.Tests` (MsiTests: service account property); `Ntm.Ui.Tests` (ProjectBoundaryTests: asInvoker) |
| Hostile or unreviewed dependency | T | Central package versions, `NuGet` vulnerability gate and CycloneDX SBOM in CI, build with warnings as errors and the recommended analyzer level, no self-contained update logic, no cloud endpoints. | CI workflow (`.github/workflows/ci.yml`) |
| Probe misuse as a scanner | I, D | Probes run only for ids in the validated policy; no host, address or port can be supplied over IPC or the CLI; sequential CLI probes, bounded concurrency (2) and exponential back-off in the service; probes send no credentials and no payload, and report the execution context (User or Service) so the two are never confused (T21). | `Ntm.Service.Tests` (ProbeSchedulerTests, ManualProbeGateTests); `Ntm.Windows.IntegrationTests` (LoopbackProbeTests, ProbeCommandTests) |

## 6. Residual risks

| # | Risk | Why it remains | Owner and action |
|---|---|---|---|
| R1 | Virtual account versus LocalSystem | The default virtual account is least privilege, but an approved-route pilot may need LocalSystem to write routes; LocalSystem is a very broad identity and the pipe and file ACLs then carry the whole boundary. | IT/security: approve LocalSystem per pilot, record the approval reference, keep the pilot group small; revert to the virtual account when the pilot ends. |
| R2 | Install-time application of the protected ProgramData DACL is unverified | `MsiLockPermissionsEx` application of the protected DACL is covered by MSI table tests only; a lab VM install has not been done. | Lab: install on a VM, inspect `icacls` on data, state and logs. Compensating control: the service re-verifies `state\` and `logs\` at startup and refuses route writes (Degraded, Event 1302) if they are insecure. |
| R3 | Masking granularity needs DPO sign-off | IPv4 reduced to /16, IPv6 to /32 and hosts to the last two labels is an engineering default; whether it meets the GDPR purpose, retention and access rules is not decided (see section 13.2 of the specification). | DPO: confirm or change the masking level; the sanitizer is one place to change. Role-based unmasking is deferred. |
| R4 | Minimum prefix and reserved list await network review | `/8` minimum and the reserved ranges (`0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`) are engineering defaults. | Network engineers: confirm before any G0 pilot; also supply the Ivanti adapter ids so VPN detection can reach High confidence. |
| R5 | Detached policy signature is not implemented | Policy integrity relies on ProgramData ACLs, the delivery channel (GPP Files as SYSTEM) and the accepted-revision rule; the signature status is always `NotPresent`. | IT: protect the GPP source share; revisit a signed policy format after the pilot. |
| R6 | Local administrators and SYSTEM are trusted | An administrator can stop the service, edit ACLs or reset `service-state.json`; the product does not defend against them. | Accepted; audit trail and GPO control remain the compensating controls. |
| R7 | Signing and SBOM depend on the release pipeline | CI produces an unsigned MSI and an SBOM; the signing certificate and the timestamp authority are outside the repository. | Release owner: sign binaries then MSI, store the SBOM with the release, verify with `Get-AuthenticodeSignature` before delivery. |
| R8 | Some controls only a lab can prove | Session-0 server check against a real service, the virtual-account ACE on a real service, a genuine elevated-admin `ReloadPolicy`, NETWORK deny from a second machine, cross-user squatting, scheduled-task UI tokens carrying INTERACTIVE, SCM DACL after install. Lab tests are `Explicit` with the `Lab` trait and are not part of the automated run. | Pilot lead: run the lab checklist before the first GPO pilot. |
| R9 | Non-crash service exits are not restarted by default | The Service Control Manager only restarts after crashes unless the failure-actions flag is set. | IT: set `sc failureflag NetworkTrafficManager 1` as in [DEPLOYMENT](DEPLOYMENT.md); the monitoring gap is documented in the [runbook](OPERATIONS-RUNBOOK.md). |
| R10 | Browser and proxy controls are outside the agent | Edge GPO conflicts, QUIC, DNS over HTTPS, WebRTC and the Squid configuration are reported or documented, not enforced. | Browser and proxy owners: validate with `edge://policy` and the lab tests T11 to T13, T16, T17. |
| R11 | Latch is sticky per policy revision | After a route conflict the agent stays `Blocked` for that revision (stricter than the specification wording), which favours safety over availability. | IT/security: confirm the behaviour; a higher accepted revision clears the latch. |
| R12 | Deferred items | Not built in the MVP: CIM effective NRPT, direct-server DNS probe, proxy credentials for probes, CLI `--sanitize`, role-based unmasking, tray balloons, CLI `reload-policy`, journal compaction. | Tracked for later releases; none is needed for the DiagnosticsOnly default. |

Out of scope by design: a WFP filter or driver ([ADR-006](adr/ADR-006-no-wfp-driver-in-mvp.md)), IPv6 route writes (IPv6 is
monitored only, [ADR-008](adr/ADR-008-ipv4-route-module-ipv6-monitored.md)), changes to the Ivanti profile, firewall, EDR, IP
forwarding, ICS/NAT or DNS configuration, and any cloud service.

## 7. Test traceability

| Acceptance id | Scenario | Main test projects | Notes |
|---|---|---|---|
| T14 | Standard user or manipulated IPC | `Ntm.Contracts.Tests`, `Ntm.Ipc.SecurityTests`, `Ntm.Service.Tests`, `Ntm.Ui.Tests` | Fuzz-style malformed input, unknown operations, forbidden members, caller from token, admin gate on `ReloadPolicy`, rate limits. |
| T15 | Remote access to the pipe | `Ntm.Ipc.SecurityTests` | Flag and DACL unit tests plus an SMB-loopback integration test with a positive control; a second machine is a lab check (R8). |
| T22 | Tampered or ambiguous policy, journal or state | `Ntm.Windows.IntegrationTests`, `Ntm.Core.Tests`, `Ntm.Service.Tests` | Reject and degrade safely, no deletion in the dark. |
| T23 | Multiple users or session change | `Ntm.Ipc.SecurityTests`, `Ntm.Service.Tests`, `Ntm.Ui.Tests` | Per-SID isolation, sanitized outbound data, one UI per session, no per-user report cache. |

Reference files: [policy schema](../policies/ntm-policy.schema.json), [DiagnosticsOnly example](../policies/examples/diagnostics-only.json),
[inert approved-routes example](../policies/examples/approved-routes-inert.json), [ADMX](../policies/admx/CompanyX.NetworkTrafficManager.admx),
[Edge proxy example](../policies/edge/edge-proxysettings.example.json), [Squid reference](reference/squid-x-proxy.conf.example),
[collection script](../scripts/Collect-NtmDiagnostics.ps1), [CI workflow](../.github/workflows/ci.yml). Review the
[MSI delivery decision](adr/ADR-007-msi-gpo-per-machine-distribution.md) together with section 4 (B5).
