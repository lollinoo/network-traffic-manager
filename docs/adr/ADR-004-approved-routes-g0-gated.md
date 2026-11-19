# ADR-004: Approved routes only after G0, ephemeral, with conservative rollback

## Status

Conditional on G0 (SPEC 19.2).

## Context

Windows picks a route by longest prefix, then effective metric. A host-wide static route for a few X destinations can restore
access to local X services while the Ivanti full tunnel is up, but it applies to every process, may conflict with the VPN profile,
and the VPN may legitimately remove it. Nothing in this ADR is permitted to weaken, replace or race the VPN: if Ivanti denies or
removes an agent route, the agent stops and IT decides. No Windows mechanism makes the whole route table transactional, so
rollback is compensating and best effort.

## Decision

The approved-route module exists but stays inert unless every condition below holds. It is optional and subordinate to G0.

### G0: the organizational gate

Before any behaviour that changes traffic paths is enabled, the organization needs: written authorization, the list of
exceptions, pilot PCs, and a compatibility check with Y. Until then only the read-only diagnostics ship in use
([ADR-003](ADR-003-diagnostics-only-default-kill-switch.md)).

### G0: the technical gate (`G0Gate.Evaluate`)

All of these must hold, and each missing one is a named blocker that keeps the module closed:

1. the policy was loaded and validated;
2. no kill switch, in the policy file or in the GPO (`KillSwitch`);
3. policy mode is `ApprovedRoutes` and the GPO `MaxMode` allows `ApprovedRoutes`;
4. an authorization reference is present and `validUntilUtc` has not passed;
5. the VPN assessment is a known `Connected` state; `Unknown` or `Disconnected` closes the gate;
6. the X network identity is confirmed on an approved, non-tunnel interface: NLM category `DomainAuthenticated`, a usable IPv4
   address, a DNS suffix match and a gateway inside an expected prefix; an SSID or adapter name is never used;
7. the route journal is healthy;
8. no conflict latch is active.

Any rejected exception also closes the gate for that evaluation (`RouteConflict`).

### Route rules (single source: `RouteSafety` plus the planner)

- IPv4 only ([ADR-008](ADR-008-ipv4-route-module-ipv6-monitored.md)); prefix length at least /8, so `/0` and the `/1` halves are
  refused; never a default or catch-all route.
- Reserved ranges are refused (0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 240.0.0.0/4), and the policy must declare the
  protected X and Y prefixes; an exception may not overlap any of them or a Y destination. The /8 minimum and the reserved list are
  flagged for network engineers to review for the real network.
- The next hop must be on-link on an approved interface that is up. An exception is refused when a more specific route already
  exists for the same prefix, when a VPN route covers it, or when it contains a DNS server or gateway of the VPN interface or an
  NRPT server (it would pull resolver traffic out of the tunnel).
- Routes are ephemeral (`ActiveStore`), never persistent; the metric is a constant 0; one exception has one validity window that
  may not exceed the authorization.
- A pre-existing identical route is recorded as not owned and is never removed. Ownership comes from the journal, not from the
  fact that a route has the same key.

### Executor invariants

- Only the policy engine creates an `AuthorizedRoutePlan` (not deserializable, no public constructor); a single coordinator holds
  the executor. The gate is re-evaluated at the current time immediately before applying.
- A single lock; a busy executor refuses instead of queuing. The intent journal append completes before every write; if the
  append fails nothing is written and the state is `JournalUnhealthy`.
- Defence in depth: the executor re-checks `RouteSafety`, and the Windows route-row builder independently refuses non-IPv4,
  prefixes below /8 and a zero interface LUID. Console mode wires a writer that refuses every write.
- After the writes the executor re-captures the table and runs the authorized probes. A failed Y probe rolls back
  (`ROUTE_CONFLICT`); a failed X probe also rolls back and reports `ENFORCEMENT_SUSPECTED`.
- Rollback runs in reverse order and removes only keys that are present and owned; a route that was replaced or modified by
  someone else is skipped and the result is incomplete.
- If the OS denies a write (the default service account may not be allowed), or the VPN removes an owned route, the batch is rolled
  back, the state is `Blocked`, and a conflict latch is recorded. The latch is sticky per policy ID and revision, stored in the
  journal, survives restart and VPN reconnect, and is cleared only by a higher accepted revision. The agent never retries
  automatically in that session.
- When the gate closes (VPN not connected, identity lost, expiry, kill switch, invalid policy) owned routes are rolled back
  immediately, also while latched. On service stop or uninstall they are rolled back within a 10 s budget.
- Recovery after a crash reads the journal and never writes. Ambiguous ownership (for example a route recreated by a third
  party) is not deleted: the state is `Degraded` and IT intervenes.

## Consequences

- Without every condition the module does nothing, and a fresh deployment is observation only.
- The strict rules refuse some exceptions a network engineer might want, such as a /7 or a prefix overlapping a protected one; the
  fix is a narrower, approved exception, not a relaxed rule.
- Rollback is best effort. An incomplete rollback is an incident (`ROLLBACK_INCOMPLETE`, event 1401) and stops the rollout.
- A VPN client that actively removes the route makes this module unusable; the supported answer is an Ivanti-side exception or a
  separate environment, not a retry loop.
- Deferred and not built: journal compaction.

## SPEC references

[docs/SPECIFICATION.md](../SPECIFICATION.md) (Italian original) sections 2 (G0), 4.1 (service states), 6 (FR-07, FR-08, FR-10), 7.3 (authorized
exceptions), 7.4 (transactions and rollback), 9.2, 14.3, 19.2 (ADR-004). Related: [Threat model](../THREAT-MODEL.md),
[Runbook](../OPERATIONS-RUNBOOK.md), [inert example policy](../../policies/examples/approved-routes-inert.json),
[policy schema](../../policies/ntm-policy.schema.json), [ADR-007](ADR-007-msi-gpo-per-machine-distribution.md).
