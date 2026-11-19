# ADR-001: .NET 10 LTS, C#, WPF, Windows 11 x64

## Status

To approve (SPEC 19.2).

## Context

Network Traffic Manager is a Windows 11 enterprise agent made of a privileged background service, a standard-user tray UI, a
read-only CLI and an MSI. It needs the Windows IP Helper API (P/Invoke), a Windows Service host, a desktop UI that runs without
elevation, and a toolchain the organization can patch centrally. The specification asks for a supported runtime, nullable
reference types, static analyzers and no cloud dependency, and leaves the WiX version to be selected.

Two third-party components have licensing implications that must be explicit:

- WiX Toolset 5.x is licensed under MS-RL. Newer WiX releases (7.x) are covered by the Open Source Maintenance Fee (OSMF) terms,
  which require accepting an EULA.
- JsonSchema.Net 8.x is MIT. Newer releases (9.x) are also covered by OSMF terms.

## Decision

- Language and runtime: C# on .NET 10 LTS with nullable reference types. The SDK is pinned in `global.json` (10.0.404).
  `Directory.Build.props` turns warnings into errors with `AnalysisLevel` 10.0-recommended; the release gate is a solution build
  with 0 warnings and 0 errors. There are no blanket suppressions.
- Platform: Windows 11 x64 only. Windows 10 LTSC, ARM64 and Windows Server are outside the initial support until explicitly
  verified.
- UI: WPF with MVVM, target `net10.0-windows`, `asInvoker` manifest (no UAC prompt). Service: .NET Worker Service with the Windows
  Service integration. CLI: `ntm`, read-only. Executables are `NetworkTrafficManager.Service.exe`,
  `NetworkTrafficManager.UI.exe` and `ntm.exe`; project folders, project names and root namespaces stay `Ntm.*`.
- Layering: `Ntm.Core` is a pure domain library (policy, validation, planning, diffing, state machine); `Ntm.Contracts` is the IPC
  contract with no reference to Core; `Ntm.Windows` holds the Windows adapters; `Ntm.Service`, `Ntm.Ui` and `Ntm.Cli` are the
  hosts. `Ntm.Ui` references only `Ntm.Contracts`.
- Publication: self-contained `win-x64`. IT must accept the package size and owns updates of the embedded runtime.
- Tests: xUnit v3 on Microsoft.Testing.Platform. Tests that need administrator rights, a VM or a machine-state change are
  `Explicit` and tagged `Lab`; read-only tests of real OS state are tagged `Integration`.
- Installer: WiX Toolset 5.0.2 (MS-RL), per-machine MSI, built separately from the solution because it consumes publish output.
  JSON Schema validation in tests: JsonSchema.Net 8.0.5 (MIT).
- Licensing guard: no WiX 7.x and no JsonSchema.Net 9.x. No automated or interactive step may accept an OSMF EULA on behalf of the
  organization; moving to a version under those terms is a decision for the organization and supersedes this ADR.
- No dependency on cloud services, no telemetry, and no PowerShell execution from product code.

## Consequences

- One language and one runtime for service, UI, CLI and tests; analyzers and nullable checks apply everywhere.
- A self-contained package is larger than a framework-dependent one, and runtime patching requires redeploying the MSI.
- The SDK and the pinned package versions must be re-evaluated deliberately, not through floating upgrades; the OSMF question is
  tracked as an open item for the organization.
- Restricting the target to Windows 11 x64 simplifies testing but excludes other Windows editions until a new ADR extends it.

## SPEC references

[docs/SPECIFICATION.md](../SPECIFICATION.md) (Italian original) sections 5 (technology stack), 16 (repository structure), 19.2 (ADR-001). Related:
[ADR-002](ADR-002-ui-service-separation-local-ipc.md), [ADR-007](ADR-007-msi-gpo-per-machine-distribution.md),
[README](../../README.md), [CI workflow](../../.github/workflows/ci.yml).
