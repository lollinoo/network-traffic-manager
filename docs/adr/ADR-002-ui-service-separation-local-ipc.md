# ADR-002: Separate the standard-user UI from the service; restricted local IPC

## Status

Proposed (SPEC 19.2).

## Context

Employees are standard domain users and must not need administrator rights. Reading some protected data and, after G0, writing
routes needs a privileged identity. The UI must therefore not touch the network itself, and the privileged service must not
become a way for a standard user to run arbitrary actions. Any local IPC endpoint is also reachable by other local processes
and sessions, so the endpoint, its caller and its server must all be treated as untrusted until checked.

## Decision

Two processes with a hard boundary:

- `NetworkTrafficManager.Service` runs in Session 0 with no UI and is the only component that can change anything.
  `NetworkTrafficManager.UI` runs as the interactive user with an `asInvoker` manifest, references only `Ntm.Contracts` and has no
  network-changing code. Closing the UI never stops the service.
- Transport: a local named pipe `\\.\pipe\CompanyX.NetworkTrafficManager.v1`. No TCP listener is opened by the endpoint service.
- Protocol: UTF-8 JSON with a 4-byte little-endian length prefix, requests up to 64 KiB, responses capped at 1 MiB, 5 s deadlines,
  protocol version 1 (distinct from the application version). Parsing is strict: unknown members, duplicates, comments, a BOM,
  trailing data, integer enums and undefined enum values are rejected. There is no polymorphic deserialization.
- Operations are an allowlist: `GetStatus`, `GetSnapshotSummary`, `RunApprovedDiagnostics`, `GetRecentEvents`,
  `ExportDiagnosticReport` for users, and `ReloadPolicy` for policy administrators only. Requests never carry a host, IP, path,
  URL, script, user name, PID or role; diagnostics are referenced by probe ID from the validated policy. `RunApprovedDiagnostics`
  is asynchronous (accepted with a run ID, or rate limited); results are read through `GetStatus`. The UI client has five
  operations and no `ReloadPolicy`.
- Server hardening: every pipe instance is created with `PIPE_REJECT_REMOTE_CLIENTS`; the first instance is created exclusively and
  there is no fallback to a non-exclusive create; an explicit DACL denies NETWORK and Anonymous and grants SYSTEM and the service
  identity full control and Administrators and INTERACTIVE read/write. The caller identity is read from the impersonation token at
  Identification level (anonymous callers, session 0 callers and session mismatches are rejected); client-supplied identity fields
  are ignored. Policy administration requires an explicit token group check (a UAC-filtered token does not count). Sessions and
  request rates are limited per SID and per operation.
- Client hardening: before sending any byte the UI verifies the server: it runs in session 0, the SCM service
  `NetworkTrafficManager` is running with the same PID as the pipe server, its image path is quoted and under
  `%ProgramFiles%\CompanyX\NetworkTrafficManager\`, its account is `LocalSystem` or `NT SERVICE\NetworkTrafficManager`, and the pipe
  owner is S-1-5-18 or the service SID. Failure is closed.
- Errors map to codes without exception text; audit events and reports pass through the sanitizer.

## Consequences

- A standard user can read status and start rate-limited, policy-defined probes, and nothing else. The UI cannot be used to change
  rules, routes or policy, even if a button were modified.
- The pipe name is not a secret; protection rests on the DACL, caller checks, validation and server authentication, and is covered
  by the IPC security tests (including the lab-only items that need two sessions).
- Two processes and a versioned protocol add maintenance cost; the contract library has no dependency on Core to keep the UI
  boundary mechanical.
- Deferred and not built: CLI `reload-policy` (IT restarts the service or waits for the policy poll), CLI `--sanitize`,
  role-based unmasking of reports and tray balloons.

## SPEC references

[docs/SPECIFICATION.md](../SPECIFICATION.md) (Italian original) sections 4 (architecture), 10.1 (privilege model), 10.2 (IPC contract), 10.3 (IPC
protection), 11 (UI), 13.1 (threat model), 19.2 (ADR-002). Related: [Threat model](../THREAT-MODEL.md),
[ADR-003](ADR-003-diagnostics-only-default-kill-switch.md), [ADR-007](ADR-007-msi-gpo-per-machine-distribution.md).
