using Ntm.Cli.Commands;
using Ntm.Core.Policy;
using Ntm.Core.Ports;
using Ntm.Core.Inventory;
using Ntm.Windows;
using Ntm.Windows.Browser;
using Ntm.Windows.Inventory;
using Ntm.Windows.Policy;
using Ntm.Windows.Probes;
using Ntm.Windows.Security;

namespace Ntm.Cli;

// Builds the CLI commands on the real Windows adapters, in the user context. Never constructs a route writer: the CLI is read-only.
internal static class CliComposition
{
    public static SnapshotCommand Snapshot(TextWriter stdout, TextWriter stderr) =>
        new(new IpHelperNetworkInventory(TimeProvider.System), stdout, stderr);

    public static DiffCommand Diff(TextWriter stdout, TextWriter stderr) => new(stdout, stderr);

    public static RouteCommand Route(TextWriter stdout, TextWriter stderr) =>
        new(new IpHelperNetworkInventory(TimeProvider.System), new NativeBestRouteQuery(), stdout, stderr);

    public static ValidatePolicyCommand ValidatePolicy(TextWriter stdout, TextWriter stderr) =>
        new(TimeProvider.System, stdout, stderr);

    public static ProbeCommand Probe(TextWriter stdout, TextWriter stderr)
    {
        var time = TimeProvider.System;
        var paths = NtmPaths.Default;
        var source = new FilePolicySource(paths.PolicyFile, SecureFileMode.Protected, paths.Root, time);
        return new ProbeCommand(
            new PolicyLoader(source, new NoRevisionStore(), time),
            new ProbeRunner(ExecutionContextKind.User, time),
            stdout,
            stderr);
    }

    public static EdgeCommand Edge(TextWriter stdout, TextWriter stderr) => new(new EdgePolicyReader(), stdout, stderr);

    // The CLI neither remembers nor persists accepted revisions: that belongs to the service.
    private sealed class NoRevisionStore : IAcceptedRevisionStore
    {
        public AcceptedRevision? Read() => null;

        public void Write(AcceptedRevision revision)
        {
        }
    }
}
