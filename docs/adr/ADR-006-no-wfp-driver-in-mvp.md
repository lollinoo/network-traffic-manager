# ADR-006: No WFP driver in the MVP

## Status

Proposed (SPEC 19.2).

## Context

A per-application split would need to classify and redirect flows per process, which is the territory of the Windows Filtering
Platform (WFP) and possibly a kernel callout driver. That brings driver signing, Secure Boot and HVCI compatibility, Driver
Verifier runs, long-term kernel maintenance and a much larger blast radius. WFP also cannot guarantee that traffic leaves a VPN,
and it cannot replace the authorization of the policy: if the VPN enforces traffic rules, a local filter is not a remedy.

## Decision

- The MVP contains no kernel driver, no WFP callout, no WFP filter and no packet redirection or capture component. It does not
  alter EDR, Windows Firewall, IP forwarding, bridges, ICS or NAT.
- The product is a diagnostic agent plus an approved-route manager ([ADR-004](ADR-004-approved-routes-g0-gated.md)) and a browser
  proxy pilot ([ADR-005](ADR-005-explicit-browser-proxy.md)).
- For a real per-process split the first option to evaluate is what the Ivanti version and license support natively (per-app
  split tunneling). A future WFP study is a separate project and ADR, and must first analyze: application identity, TCP and UDP
  flows, DNS, IPv6, child processes, effective routing, loop detection, compatibility with existing filters, driver signing,
  Secure Boot/HVCI, Driver Verifier and maintenance.
- A static route stays host-wide and cannot be tied to one process; the documentation says so wherever per-application behaviour
  is discussed.

## Consequences

- No driver release process or kernel-mode test matrix is needed, and the software never requires broad EDR exclusions.
- Per-application separation is not offered: a user needing it relies on the browser proxy, an Ivanti capability, or a separate
  environment (for example VDI).
- Reintroducing a driver later requires a new, explicitly approved decision.

## SPEC references

[docs/SPECIFICATION.md](../SPECIFICATION.md) (Italian original) sections 1.3 (out of scope), 3 (strategy), 5 (technology), 8.4 (proxy limits and future
per-process split), 13.2 (mandatory measures), 19.2 (ADR-006). Related: [Threat model](../THREAT-MODEL.md),
[README](../../README.md).
