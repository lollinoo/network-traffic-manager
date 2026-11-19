# Network Traffic Manager

Network Traffic Manager (product name `NetworkTrafficManager`, placeholder organisation `CompanyX`) is an enterprise
network-diagnostics agent for Windows 11, written in C# on .NET 10. It observes the network state of a managed
workstation (interfaces, routes, DNS, VPN client state, browser proxy policy), runs approved diagnostic probes and
reports what it finds. The authoritative specification is [docs/SPECIFICATION.md](docs/SPECIFICATION.md) (Italian original); this README is a
short English entry point.

## Purpose and non-goals

The default operating mode is **DiagnosticsOnly**: the agent reads state and reports it. It changes nothing on the
machine.

An optional approved-route module exists, but it stays inert unless every G0 condition holds at the same time: a valid
policy in `ApprovedRoutes` mode with unexpired authorization, kill switch off, effective mode not capped by `MaxMode`,
a known and connected VPN state, an identified and allowed network, no conflict latched and a healthy route journal.
When active, it can only manage IPv4 routes that an administrator listed explicitly in the policy. It never installs a
default or catch-all route, and it refuses any prefix shorter than /8. A list of reserved ranges is flagged for review by
network engineers (see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)).

Non-goals:

- No Windows Filtering Platform (WFP) usage, no kernel driver ([ADR-006](docs/adr/ADR-006-no-wfp-driver-in-mvp.md)).
- No VPN bypass and no interference with the VPN client; if the VPN client removes or denies a route, the agent stops
  and does not try to re-add it.
- No cloud telemetry: nothing is sent off the machine. Reports are produced locally and the user decides what to share.
- No claim that the tool protects, secures or certifies anything. It is a diagnostic aid with a deliberately small,
  reviewable write path.
- IPv6 is monitored and reported, not managed ([ADR-008](docs/adr/ADR-008-ipv4-route-module-ipv6-monitored.md)).

Deferred and documented, not built: CIM effective NRPT, direct-server DNS probe, proxy credentials for probes, CLI
`--sanitize`, role-based unmasking, tray balloons, CLI `reload-policy`, journal compaction.

## Components

| Project | Output | Role |
|---|---|---|
| `src/Ntm.Core` | library | Pure domain logic: inventory model, snapshot diff, policy parser/validator, G0 gate, route planner, state machine, probe evaluation, sanitizer. No OS calls. |
| `src/Ntm.Contracts` | library | Versioned IPC protocol and DTOs with strict framing. |
| `src/Ntm.Windows` | library | Windows adapters (IP Helper, network list manager, registry, SCM, event log reading). |
| `src/Ntm.Service` | `NetworkTrafficManager.Service.exe` | Privileged Windows Service: owns policy, state, audit and the (inert by default) route module. |
| `src/Ntm.Ui` | `NetworkTrafficManager.UI.exe` | WPF tray application; talks only to the service, through the IPC contract. |
| `src/Ntm.Cli` | `ntm.exe` | Read-only command-line tool. |

The service listens on the local named pipe `\\.\pipe\CompanyX.NetworkTrafficManager.v1`, created with an explicit DACL
and no remote access. The UI runs as the signed-in user and cannot perform privileged actions itself
([ADR-002](docs/adr/ADR-002-ui-service-separation-local-ipc.md)).

The service account defaults to the virtual account `NT SERVICE\NetworkTrafficManager`. Pilots of the route module that
need more rights set the MSI property `SERVICEACCOUNT=LocalSystem`. Administrators can override the policy file through
two machine-wide GPO values: `KillSwitch` (DWORD, ORed with the kill switch in the policy file) and `MaxMode` (REG_SZ,
caps the effective mode; absent or invalid means `DiagnosticsOnly`).

## Repository layout

```text
README.md
docs/            specification (Italian), threat model, deployment, runbook, ADRs, reference configs
src/             Ntm.Core, Ntm.Contracts, Ntm.Windows, Ntm.Service, Ntm.Ui, Ntm.Cli
tests/           Ntm.Core.Tests, Ntm.Contracts.Tests, Ntm.Windows.IntegrationTests,
                 Ntm.Ipc.SecurityTests, Ntm.Service.Tests, Ntm.Ui.Tests, Ntm.Deployment.Tests
installer/       WiX project and package definition (MSI), built outside the solution
policies/        JSON Schema, examples, ADMX/ADML templates, Edge example
scripts/         read-only diagnostics collection script
Directory.Build.props, Directory.Packages.props, global.json, NetworkTrafficManager.sln
```

## Prerequisites

- Windows 11 (x64).
- .NET SDK 10.0.404, pinned in `global.json` (`rollForward: latestFeature`, no prerelease). A per-user install is enough.
- If the SDK is installed per-user and is not on `PATH`, call it by full path (for example
  `%USERPROFILE%\.dotnet\dotnet.exe`).
- `dotnet build` and `dotnet test` do not need extra environment variables. **Built executables** (for example
  `ntm.exe`, run from `bin` rather than from a self-contained publish) need `DOTNET_ROOT` pointing at the per-user
  install:

  ```powershell
  $env:DOTNET_ROOT = "$env:USERPROFILE\.dotnet"
  ```

- To build the MSI: WiX 5.0.2 (restored through the `WixToolset.Sdk` MSBuild SDK pinned in `global.json`).

## Build

```powershell
dotnet build NetworkTrafficManager.sln -c Release
```

The build is expected to finish with 0 warnings and 0 errors (warnings are treated as errors).

## Test

```powershell
dotnet test --solution NetworkTrafficManager.sln -c Release
```

Tests run on the Microsoft Testing Platform with xunit v3. Test categories:

| Category | What it covers | Runs by default |
|---|---|---|
| (none) | Pure unit and component tests; fakes for every OS boundary | Yes |
| `Integration` | Read-only checks against the real operating system | Yes |
| `Lab` | Needs administrator rights, a VM or a machine-state change; marked `Explicit` | No |

`Lab` tests are skipped unless explicitly requested, and should only be run on an authorised lab VM:

```powershell
dotnet test --project tests/Ntm.Windows.IntegrationTests -c Release --explicit only --filter-trait "Category=Lab"
```

Native route-write APIs are only ever exercised behind fakes in the default run. If a hosted runner cannot run the
`Integration` category, add `--filter-not-trait "Category=Integration"`.

## Publish

```powershell
dotnet publish src/Ntm.Service -c Release -r win-x64 --self-contained -o artifacts/publish
dotnet publish src/Ntm.Ui      -c Release -r win-x64 --self-contained -o artifacts/publish
dotnet publish src/Ntm.Cli     -c Release -r win-x64 --self-contained -o artifacts/publish
```

The output contains `NetworkTrafficManager.Service.exe`, `NetworkTrafficManager.UI.exe` and `ntm.exe`.

## MSI

The installer uses WiX 5.0.2 and is not part of the solution. It consumes the publish output above:

```powershell
dotnet build installer/Ntm.Installer.wixproj -c Release
```

The package is per-machine and meant for GPO software installation; see
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and
[ADR-007](docs/adr/ADR-007-msi-gpo-per-machine-distribution.md). Signing is part of the release process, not of this
command.

## CLI usage

`ntm` is read-only. It writes JSON (UTF-8) to stdout; errors also appear on stderr as
`{"ok":false,"code":"...","message":"..."}`.

| Command | Purpose |
|---|---|
| `ntm snapshot [--out <file>]` | Capture the current network inventory (interfaces, addresses, DNS, routes, VPN state). |
| `ntm diff <a.json> <b.json>` | Compare two snapshots. Exit 0 only when nothing changed. |
| `ntm route <ip>` | Show which interface, next hop and prefix the OS would use for an address. |
| `ntm validate-policy <file>` | Parse and validate a policy file; prints validity, revision, effective mode and issues. |
| `ntm probe [--id <id>]...` | Run the probes defined in the installed policy (all, or only the given ids), as the current user. |
| `ntm edge` | Report the Microsoft Edge proxy-related policies found in the machine and user hives. |
| `ntm help`, `ntm --help`, `ntm --version` | Usage and version. |

Exit codes: 0 success, 1 negative domain result (for example an invalid policy), 2 usage error, 3 input or I/O error,
4 internal error.

Example:

```powershell
ntm snapshot --out before.json
# ... change something, for example connect the VPN ...
ntm snapshot --out after.json
ntm diff before.json after.json
ntm validate-policy policies/examples/diagnostics-only.json
```

## Policy and reference files

- [policies/ntm-policy.schema.json](policies/ntm-policy.schema.json): JSON Schema for the policy file (structural check;
  the C# validator in `Ntm.Core` is authoritative).
- [policies/examples/diagnostics-only.json](policies/examples/diagnostics-only.json): minimal DiagnosticsOnly policy.
- [policies/examples/approved-routes-inert.json](policies/examples/approved-routes-inert.json): approved-routes example
  that is inert by construction (expired, placeholder authorization, documentation-only addresses).
- [policies/admx/CompanyX.NetworkTrafficManager.admx](policies/admx/CompanyX.NetworkTrafficManager.admx): GPO template
  for `KillSwitch` and `MaxMode`.
- [policies/edge/edge-proxysettings.example.json](policies/edge/edge-proxysettings.example.json): Edge proxy settings
  template for a separate pilot GPO ([ADR-005](docs/adr/ADR-005-explicit-browser-proxy.md)).
- [docs/reference/squid-x-proxy.conf.example](docs/reference/squid-x-proxy.conf.example): inert reference proxy
  configuration.
- [scripts/Collect-NtmDiagnostics.ps1](scripts/Collect-NtmDiagnostics.ps1): read-only support collection script.
- [.github/workflows/ci.yml](.github/workflows/ci.yml): CI workflow (build and test).

## Documentation

- [docs/SPECIFICATION.md](docs/SPECIFICATION.md): full specification (Italian original).
- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md): assets, trust boundaries, threats, controls, residual risks.
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md): MSI and GPO deployment guide, `SERVICEACCOUNT`, `KillSwitch` and `MaxMode`.
- [docs/OPERATIONS-RUNBOOK.md](docs/OPERATIONS-RUNBOOK.md): event IDs, status codes, support collection, revocation plan.

Architecture decision records:

| ADR | Decision |
|---|---|
| [ADR-001](docs/adr/ADR-001-dotnet10-wpf-win11.md) | .NET 10, WPF, Windows 11 |
| [ADR-002](docs/adr/ADR-002-ui-service-separation-local-ipc.md) | UI and service separation over local IPC |
| [ADR-003](docs/adr/ADR-003-diagnostics-only-default-kill-switch.md) | DiagnosticsOnly by default, with a kill switch |
| [ADR-004](docs/adr/ADR-004-approved-routes-g0-gated.md) | Approved routes gated by G0 |
| [ADR-005](docs/adr/ADR-005-explicit-browser-proxy.md) | Explicit browser proxy |
| [ADR-006](docs/adr/ADR-006-no-wfp-driver-in-mvp.md) | No WFP and no driver in the MVP |
| [ADR-007](docs/adr/ADR-007-msi-gpo-per-machine-distribution.md) | MSI and GPO per-machine distribution |
| [ADR-008](docs/adr/ADR-008-ipv4-route-module-ipv6-monitored.md) | IPv4-only route module, IPv6 monitored |
