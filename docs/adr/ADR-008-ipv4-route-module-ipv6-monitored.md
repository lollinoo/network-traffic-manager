# ADR-008: IPv4-only route module, IPv6 monitored

## Status

To approve (SPEC 19.2).

## Context

The initial need is a few IPv4 destinations. IPv6 adds a second routing table, router advertisements, dual-stack name resolution
and different VPN behaviour. A route exception on one family can be bypassed by traffic on the other, and the VPN profile may or
may not cover IPv6. Disabling IPv6 to avoid the question is an unacceptable workaround because it alters host configuration and
can sidestep policy.

## Decision

- The route module handles IPv4 only. An IPv6 route exception is rejected by the policy validator (`RouteIpv6NotSupported`) and,
  again, by the planner and executor safety check; the policy schema allows only IPv4 route CIDRs with `/1` to `/32` before the
  stricter /8 rule; the Windows route builder independently refuses non-IPv4. There is no automatic IPv6 split, ever.
- Minimum prefix /8, and the reserved ranges 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4 and 240.0.0.0/4 are rejected
  ([ADR-004](ADR-004-approved-routes-g0-gated.md)). Both limits are flagged for network engineers to validate against the real
  X and Y address plans (private ranges are not on the reserved list, so protection against overlap with Y comes from the declared
  protected prefixes).
- IPv6 is still inventoried and diagnosed: addresses, gateways, DNS and routes appear in snapshots and in before/after VPN
  diffs. Protected prefixes may list IPv6 prefixes for documentation and overlap detection.
- The snapshot differ emits the finding `Ipv6PathOutsideTunnel` when the IPv4 default path is owned by a VPN interface but the
  IPv6 path is not, and tracks IPv6 default-owner changes (`DefaultOwnerChangedV6`) so a possible leak outside the tunnel is shown
  to the pilot team instead of fixed silently.
- The pilot must show that IPv6 creates no unauthorized path. The agent does not disable IPv6, NRPT, firewall or corporate DNS.
- DNS is observed, not changed: servers and NRPT rules (group policy and local) are inventoried and a planned route is refused if
  it would capture a VPN or NRPT resolver. Deferred and not built: the CIM effective NRPT view and a direct-to-server DNS probe.

## Consequences

- Smaller code, easier proof of the route invariants, and no risk of an IPv6 side effect on Y's perimeter.
- Dual-stack hosts may still reach an X destination over IPv6 by native routing; the finding makes this visible but the agent does
  not act on it.
- Adding IPv6 routes later requires a new ADR, new safety rules, a schema change and a new test matrix.
- The /8 floor is permissive for a single exception; policy authors should still request the narrowest approved prefix.

## SPEC references

[docs/SPECIFICATION.md](../SPECIFICATION.md) (Italian original) sections 6 (FR-01, FR-03, FR-17), 7.1 (inventory), 7.3 (authorized exceptions), 12 (DNS,
IPv6 and edge cases), 19.2 (ADR-008). Related: [policy schema](../../policies/ntm-policy.schema.json),
[Threat model](../THREAT-MODEL.md), [Runbook](../OPERATIONS-RUNBOOK.md).
