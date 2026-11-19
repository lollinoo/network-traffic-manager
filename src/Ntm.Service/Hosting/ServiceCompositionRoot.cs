using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ntm.Core.Inventory;
using Ntm.Core.Policy;
using Ntm.Core.Ports;
using Ntm.Core.Routing;
using Ntm.Service.Audit;
using Ntm.Service.Handling;
using Ntm.Service.Ipc;
using Ntm.Service.Orchestration;
using Ntm.Service.Probes;
using Ntm.Service.Routing;
using Ntm.Service.Snapshots;
using Ntm.Service.State;
using Ntm.Windows;
using Ntm.Windows.Browser;
using Ntm.Windows.Inventory;
using Ntm.Windows.Journal;
using Ntm.Windows.Notifications;
using Ntm.Windows.Policy;
using Ntm.Windows.Probes;
using Ntm.Windows.Routing;
using Ntm.Windows.Security;

namespace Ntm.Service.Hosting;

// The only place where the service is wired (D15). Core logic and service building blocks go in AddNtmServiceCore; everything that
// touches the OS goes in AddNtmWindowsAdapters. The approved-route executor is built inside RouteCoordinator and never registered (D16),
// and the native route writer is only ever reachable in service mode (D17, NFR-08).
internal static class ServiceCompositionRoot
{
    private const long MaxLogFileBytes = 50L * 1024 * 1024;
    private const int DefaultRetentionDays = 30;

    // pipe is a test seam: PipeServerOptions.PipeName is internal, so only tests and this assembly can override the pipe name.
    // Hosted services start in registration order (orchestrator first, so Starting is published before the pipe listens)
    // and stop in reverse (pipe first, orchestrator last, so it can roll back within the shutdown timeout).
    public static IServiceCollection AddNtmServiceCore(this IServiceCollection services, ServiceOptions options, PipeServerOptions? pipe = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);

        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton(options);
        services.AddSingleton(pipe ?? new PipeServerOptions());
        services.AddSingleton<IRoutePlanner, RoutePlanner>();

        services.AddSingleton<TriggerInbox>();
        services.AddSingleton(sp => new ServiceStatusStore(ServiceStatus.Starting(sp.GetRequiredService<TimeProvider>().GetUtcNow())));
        services.AddSingleton<SnapshotStore>();
        services.AddSingleton<ExpiryScheduler>();
        services.AddSingleton(sp => new PowerSignalSource(
            sp.GetRequiredService<TriggerInbox>(), sp.GetRequiredService<TimeProvider>(), options.ResumeDebounce));

        services.AddSingleton<AuditRateLimiter>();
        services.AddSingleton(new RecentEventsRing(options.RecentEventsCapacity));
        services.AddSingleton<IAuditSink>(sp => sp.GetRequiredService<RecentEventsRing>());
        services.AddSingleton<IAuditLog>(sp =>
        {
            var status = sp.GetRequiredService<ServiceStatusStore>();
            return new AuditLog(
                sp.GetRequiredService<TimeProvider>(),
                () => ScopeOf(status.Current),
                sp.GetRequiredService<AuditRateLimiter>(),
                sp.GetServices<IAuditSink>());
        });
        services.AddSingleton<IpcAuditAdapter>();
        services.AddSingleton<IIpcAuditSink>(sp => sp.GetRequiredService<IpcAuditAdapter>());

        services.AddSingleton<ProbeResultStore>();
        services.AddSingleton(sp => new ManualProbeGate(sp.GetRequiredService<TimeProvider>(), options.ManualProbeMinInterval));
        services.AddSingleton<ProbeScheduler>();

        // The single holder of the executor: built here from the ports, never exposed.
        services.AddSingleton(sp => new RouteCoordinator(
            sp.GetRequiredService<INetworkInventory>(),
            sp.GetRequiredService<IRouteTableWriter>(),
            sp.GetRequiredService<IRouteJournal>(),
            sp.GetRequiredService<IProbeRunner>(),
            sp.GetRequiredService<IRoutePlanner>(),
            sp.GetRequiredService<TimeProvider>()));

        services.AddSingleton<StartupRecovery>();
        services.AddSingleton<ServiceOrchestrator>();
        services.AddSingleton<IIpcRequestHandler, IpcRequestHandler>();

        services.AddHostedService(sp => sp.GetRequiredService<ServiceOrchestrator>());
        services.AddHostedService(sp => sp.GetRequiredService<ProbeScheduler>());
        services.AddHostedService(sp => new NetworkChangePump(
            sp.GetRequiredService<INetworkChangeSource>(), sp.GetRequiredService<TriggerInbox>(), sp.GetRequiredService<TimeProvider>()));
        services.AddHostedService(sp => new PolicyPoller(
            sp.GetRequiredService<TriggerInbox>(), sp.GetRequiredService<TimeProvider>(), options.PolicyPollInterval));
        services.AddHostedService<NamedPipeIpcServer>();
        return services;
    }

    // consoleMode: the policy is read Unprotected, the journal is not ACL-checked, there is no Event Log sink, and the route table
    // writer is the refusing one. Service mode: Protected policy reads, ACL-verified journal, Event Log, and the native writer.
    public static IServiceCollection AddNtmWindowsAdapters(this IServiceCollection services, NtmPaths paths, bool consoleMode)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(paths);

        // Decided once, before any sink or writer exists: the orchestrator reports the verdict (1302, Degraded).
        var data = consoleMode ? DataDirectoryReport.Secure : DataDirectoryReport.Check(paths);
        services.AddSingleton(data);

        services.AddSingleton<INetworkInventory>(sp => new IpHelperNetworkInventory(sp.GetRequiredService<TimeProvider>()));
        services.AddSingleton<INetworkChangeSource>(sp => new NetworkChangeMonitor(sp.GetRequiredService<TimeProvider>()));
        services.AddSingleton<IProbeRunner>(sp => new ProbeRunner(ExecutionContextKind.Service, sp.GetRequiredService<TimeProvider>()));
        services.AddSingleton<IAdminOverridesSource, AdminRegistrySettingsReader>();
        services.AddSingleton<IEdgePolicyReader, EdgePolicyReader>();

        services.AddSingleton<IPolicySource>(sp => new FilePolicySource(
            paths.PolicyFile,
            consoleMode ? SecureFileMode.Unprotected : SecureFileMode.Protected,
            paths.Root,
            sp.GetRequiredService<TimeProvider>()));
        services.AddSingleton(new ServiceStateFile(paths.ServiceStateFile));
        services.AddSingleton<IAcceptedRevisionStore>(sp => sp.GetRequiredService<ServiceStateFile>());
        services.AddSingleton<IPolicyProvider>(sp => new PolicyLoader(
            sp.GetRequiredService<IPolicySource>(), sp.GetRequiredService<IAcceptedRevisionStore>(), sp.GetRequiredService<TimeProvider>()));

        services.AddSingleton<IRouteJournal>(new JsonlRouteJournal(
            paths.JournalFile,
            consoleMode ? static _ => null : static directory => SecureDirectory.Verify(directory, AclInspector.StateWriters),
            consoleMode ? null : static security => AclInspector.FindViolation(security, AclInspector.StateWriters)));
        if (consoleMode)
        {
            services.AddSingleton<IRouteTableWriter, RefusingRouteTableWriter>();
        }
        else
        {
            // T22: with state\ or logs\ not trusted the service can never write a route; the journal's own ACL check also
            // degrades the startup recovery.
            services.AddSingleton<IRouteTableWriter>(_ => data.IsSecure ? new NativeRouteTableWriter() : new RefusingRouteTableWriter());
            services.AddSingleton<IAuditSink>(new EventLogSink());
        }

        // The orchestrator applies policy.logging to the writer (it exists even without the sink: nothing opens before a record).
        services.AddSingleton(sp => new RotatingJsonlWriter(
            paths.LogsDirectory,
            sp.GetRequiredService<TimeProvider>(),
            MaxLogFileBytes,
            DefaultRetentionDays,
            sp.GetRequiredService<ServiceOptions>().LogQuotaBytes));
        if (!data.Insecure.Contains(DataDirectoryReport.Logs))
        {
            services.AddSingleton<IAuditSink>(sp => new JsonlAuditSink(sp.GetRequiredService<RotatingJsonlWriter>()));
        }

        return services;
    }

    private static AuditScope ScopeOf(ServiceStatus status) =>
        new(status.Policy?.PolicyId, status.Policy?.Revision, status.State.ToString());
}

// T22: the state\ and logs\ directories that are missing, redirected or writable by unprivileged users (service mode only; console
// mode never writes routes and does not trust the data directory, so it is always Secure).
internal sealed record DataDirectoryReport(IReadOnlyList<string> Insecure)
{
    public const string State = "state";
    public const string Logs = "logs";

    public static DataDirectoryReport Secure { get; } = new([]);

    public bool IsSecure => Insecure.Count == 0;

    public static DataDirectoryReport Check(NtmPaths paths) =>
        new([.. new[] { (State, paths.StateDirectory), (Logs, paths.LogsDirectory) }.Where(d => !DataDirectoryGuard.Check(d.Item2).IsOk).Select(d => d.Item1)]);
}
