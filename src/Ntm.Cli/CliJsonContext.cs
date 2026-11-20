using System.Net;
using System.Text.Json.Serialization;
using Ntm.Core.Browser;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Policy;
using Ntm.Core.Probes;
using Ntm.Core.Routing;
using Ntm.Core.Serialization;

namespace Ntm.Cli;

// CLI-only output records: the commands fill them, CliOutput writes them. Snapshot and diff go through CoreJson instead.

// "ntm snapshot --out": the file was written.
internal sealed record SnapshotWritten(bool Ok, string Path, int Interfaces, int Routes);

// "ntm route": the computed selection (RouteSelector) next to the native answer. Agreement: both name the same interface and next hop.
internal sealed record RouteReport(
    IPAddress Destination, bool Found, string? InterfaceName, Guid? InterfaceId, IPAddress? NextHop, Cidr? Prefix, long? EffectiveMetric,
    ulong? NativeInterfaceLuid, IPAddress? NativeNextHop, bool Agreement, RouteSelectionOutcome Selection);

// Code is the PolicyErrorCode wire name (WireName.Of), Path the JSON pointer.
internal sealed record PolicyIssueLine(string Code, IssueSeverity Severity, string Path);

// Mode is the effective mode (ModeResolver). PolicyId and Revision are null when no policy could be read.
internal sealed record ValidatePolicyReport(
    bool Valid, string? PolicyId, long? Revision, PolicyMode Mode, bool KillSwitch, IReadOnlyList<PolicyIssueLine> Issues);

// Outcome is null for a skipped line. Code is the wire name (PROBE_OK, ..., SKIPPED_CONTEXT).
internal sealed record ProbeLine(
    string Id, ProbeProtocol Protocol, ExecutionContextKind Context, ProbeOutcome? Outcome, string Code, bool MeetsExpectation,
    long ElapsedMs, int? HttpStatus);

// Context is the context the probes ran in (always User, T21). Code is set when no probe ran: NO_PROBES or PROBE_NOT_IN_POLICY.
internal sealed record ProbeReport(ExecutionContextKind Context, IReadOnlyList<ProbeLine> Results, string? Code);

internal sealed record EdgeReport(EdgePolicyReport Machine, EdgePolicyReport User);

// Written to stderr; Ok is always false.
internal sealed record CliError(bool Ok, string Code, string Message);

[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true,
    Converters = [typeof(IPAddressJsonConverter), typeof(CidrJsonConverter)])]
[JsonSerializable(typeof(SnapshotWritten))]
[JsonSerializable(typeof(RouteReport))]
[JsonSerializable(typeof(ValidatePolicyReport))]
[JsonSerializable(typeof(ProbeReport))]
[JsonSerializable(typeof(EdgeReport))]
[JsonSerializable(typeof(CliError))]
internal sealed partial class CliJsonContext : JsonSerializerContext;
