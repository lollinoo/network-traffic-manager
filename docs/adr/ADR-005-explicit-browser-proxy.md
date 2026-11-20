# ADR-005: Dedicated explicit browser proxy instead of generalized interception

## Status

Conditional on G0 (SPEC 19.2).

## Context

Some X sites work only partially because they load public resources (APIs, CDNs, federated login) that the Y perimeter denies. A
route cannot be limited to one process, so it cannot serve a browser-only need. A browser proxy can, but it is not a general split
tunnel: it does not catch UDP, QUIC/HTTP3, WebRTC, DoH, Windows services or early name resolution, and it must not change the
configuration of the Y browser or mail applications.

## Decision

- Use the browser's own supported policy, not interception: Microsoft Edge `ProxySettings` delivered by ADMX in a dedicated GPO,
  with its own targeting and rollback, independent of the agent policy and of the service mode. The proxy is a deliberate,
  explicit one (no PAC with an unauthorized direct fallback). The legacy proxy policies must not be set at the same time.
  The example is [edge-proxysettings.example.json](../../policies/edge/edge-proxysettings.example.json) (a fixed server list, an
  empty bypass list). Browser features the proxy does not catch (`QuicAllowed`, `DnsOverHttpsMode`, `WebRtcIPHandling`) are
  governed with official Edge policies in the same separate GPO where the pilot needs them.
- The proxy is an administered forward proxy in an X zone, not on the Y network and not on each PC: Squid or an equivalent,
  strong authentication (Kerberos/Negotiate, not IP-only), egress ACLs to approved X and public services, deny-by-default, no access
  to loopback, link-local, private or metadata ranges even after DNS resolution, CONNECT only to allowed ports, TLS end to end
  with no SSL bump, no HTTP content in the logs. A reference is in
  [squid-x-proxy.conf.example](../reference/squid-x-proxy.conf.example); the final file depends on the approved networks.
- WinHTTP and the global Windows proxy are never modified. A distinct X browser is used; two Edge profiles do not isolate traffic.
- The agent only inspects. It reads the effective Edge policy (machine in the service, machine and user in `ntm edge`) and
  evaluates it against the policy `browser` section: proxy expected or not, `ProxySettings` present, legacy conflict, server
  mismatch. It never writes proxy settings. Probes may target an approved proxy endpoint only through the `viaProxy` flag of a
  policy-defined target; the UI cannot specify a destination. Probes never send credentials.
- The pilot needs G0 approval from X and Y and a check that the proxy is reachable from the pilot PCs.
- Revocation is a separate IT process: removing or replacing the Edge GPO, checking `edge://policy`, handling tattooed GPP
  values, and server-side ACL revocation if the DC is unreachable. The agent kill switch does not revoke already applied Edge
  policy.

## Consequences

- No custom proxy and no traffic-interception code to build; the product reports state and reachability.
- Browser-only: other applications keep their current path. UDP-based browser features need explicit policy and testing.
- The proxy becomes a high-value component: its ACLs, authentication and logging must be reviewed by X security before the pilot.
- Deferred and not built: proxy credentials for probes.

## SPEC references

[docs/SPECIFICATION.md](../SPECIFICATION.md) (Italian original) sections 3 (strategy), 8 (proxy and application separation), 9.1 and 9.2 (browser
policy), 12 (DNS, IPv6), 14.3 (revocation), 19.2 (ADR-005). Related: [Deployment guide](../DEPLOYMENT.md),
[Runbook](../OPERATIONS-RUNBOOK.md), [Threat model](../THREAT-MODEL.md),
[ADR-006](ADR-006-no-wfp-driver-in-mvp.md).
