# ADR-003: DiagnosticsOnly as the default mode, with an administrative kill switch

## Status

Proposed (SPEC 19.2).

## Context

The product may be deployed before any written approval (G0) to change traffic paths exists. A missing, expired, invalid or
revoked policy must therefore leave the agent observing only, and IT must have a way to stop all active behaviour quickly that
does not depend on editing the policy file alone. The agent never overrides VPN, EDR or Windows constraints; those can only close
the gate, they are never inputs that open it.

## Decision

- Modes: `DiagnosticsOnly` (default) and `ApprovedRoutes`. The browser proxy pilot is independent and has its own GPO
  ([ADR-005](ADR-005-explicit-browser-proxy.md)); it is not a side effect of the service mode.
- Effective mode is resolved by a pure function, first match wins:
  1. no policy (missing): `DiagnosticsOnly`, no approval;
  2. policy invalid: `DiagnosticsOnly`;
  3. kill switch: the policy `killSwitch` flag OR the HKLM GPO value `KillSwitch` (DWORD; any non-zero value is on, the two are
     ORed), result `DiagnosticsOnly`;
  4. `ApprovedRoutes` with an expired authorization (`validUntilUtc` in the past): `DiagnosticsOnly`;
  5. policy mode `DiagnosticsOnly`: `DiagnosticsOnly`;
  6. GPO `MaxMode` (REG_SZ, under `HKLM\SOFTWARE\Policies\CompanyX\NetworkTrafficManager`) caps the mode; absent, invalid or
     `DiagnosticsOnly` yields `DiagnosticsOnly` (reason `ModeCapped`), so `ApprovedRoutes` needs an explicit GPO value;
  7. otherwise `ApprovedRoutes`.
- The kill switch inhibits the agent's active operations and triggers rollback of the agent's own routes only. It does not alter
  Ivanti, other routes or any other policy, and it does not revoke the Edge proxy GPO, which follows the separate revocation plan
  in the [runbook](../OPERATIONS-RUNBOOK.md).
- The policy is read from one fixed protected path (`%ProgramData%\CompanyX\NetworkTrafficManager\policy.json`); there is no path
  override. Pickup is `ReloadPolicy` plus a five-minute poll with a hash compare. A policy is validated before anything else
  happens; the previous mode is never kept on a read failure.
- Anti-rollback is fail closed: the revision must increase, a lower revision is rejected, the same revision with different content
  is rejected, and a `policyId` different from the last accepted one is rejected. The last accepted revision lives in
  `state\service-state.json`; IT resets that file to authorize a downgrade or a new policy lineage.
- `Preview` (the planned operations) is always computed, also in `DiagnosticsOnly`, and never changes anything (FR-15).
- Precedence follows SPEC 9.3: existing VPN/EDR/Windows constraints, then kill switch, revocation and expiry, then valid
  administrative policy, then the diagnostic default, then user preferences (which never affect the network).

## Consequences

- Absent configuration is safe by construction: a fresh install does nothing but observe and report.
- Two independent switches (file and GPO) give IT a fast, centrally pushed stop, and a GPO cap prevents a mistaken policy file
  from enabling the route module on machines not in the pilot.
- Resetting the accepted-revision file is an administrative action; the message to IT is explicit when a lineage change is
  rejected.
- Operators must know that the kill switch does not revoke proxy settings already applied to Edge.

## SPEC references

[docs/SPECIFICATION.md](../SPECIFICATION.md) (Italian original) sections 6 (FR-10, FR-14, FR-15), 9.2 (validation rules), 9.3 (precedence), 14.3
(update and rollback), 19.2 (ADR-003). Related: [ADR-004](ADR-004-approved-routes-g0-gated.md),
[Deployment guide](../DEPLOYMENT.md), [diagnostics-only example](../../policies/examples/diagnostics-only.json),
[ADMX template](../../policies/admx/CompanyX.NetworkTrafficManager.admx).
