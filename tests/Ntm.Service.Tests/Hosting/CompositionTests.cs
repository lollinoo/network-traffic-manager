using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Ntm.Core.Execution;
using Ntm.Core.Policy;
using Ntm.Core.Ports;

using Ntm.Service.Audit;
using Ntm.Service.Hosting;
using Ntm.Service.Ipc;
using Ntm.Service.Orchestration;
using Ntm.Service.Probes;
using Ntm.Service.Routing;
using Ntm.Service.Tests.Builders;
using Ntm.Service.Tests.Fakes;
using Ntm.Windows;

namespace Ntm.Service.Tests.Hosting;

public sealed class CompositionTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "ntm-compose-" + Guid.NewGuid().ToString("N"));
    private readonly List<IHost> _hosts = [];

    public void Dispose()
    {
        foreach (var host in _hosts)
        {
            host.Dispose();
        }

        if (Directory.Exists(_root))
        {
            Directory.Delete(_root, recursive: true);
        }
    }

    [Fact]
    public void Build_ConsoleMode_ResolvesEveryHostedService()
    {
        var host = Build(consoleMode: true);

        var hosted = host.Services.GetServices<IHostedService>().Select(s => s.GetType()).ToList();

        Assert.Equal(
            [typeof(ServiceOrchestrator), typeof(ProbeScheduler), typeof(NetworkChangePump), typeof(PolicyPoller), typeof(NamedPipeIpcServer)],
            hosted);
    }

    [Fact]
    public void Build_ServiceMode_ResolvesEveryHostedService()
    {
        var host = Build(consoleMode: false, sink: new MemoryAuditSink());

        var hosted = host.Services.GetServices<IHostedService>().ToList();

        Assert.Equal(5, hosted.Count);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Build_AnyMode_ApprovedRouteExecutorIsNotResolvable(bool consoleMode)
    {
        var host = Build(consoleMode);

        Assert.Null(host.Services.GetService<IApprovedRouteExecutor>());
        Assert.Null(host.Services.GetService<ApprovedRouteExecutor>());
    }

    [Fact]
    public void Build_AnyMode_RouteCoordinatorIsResolvableWithAnEmptyLedger()
    {
        var host = Build(consoleMode: true);

        var coordinator = host.Services.GetRequiredService<RouteCoordinator>();

        Assert.Same(coordinator, host.Services.GetRequiredService<RouteCoordinator>());
        Assert.Empty(coordinator.Ledger.Owned);
    }

    [Fact]
    public void Build_ConsoleMode_RouteTableWriterRefusesEveryWrite()
    {
        var host = Build(consoleMode: true);

        var writer = host.Services.GetRequiredService<IRouteTableWriter>();

        var request = new RouteWriteRequest(1, Ntm.Core.Net.Cidr.Parse("192.0.2.0/24"), System.Net.IPAddress.Parse("192.0.2.1"), 0);
        Assert.IsType<RefusingRouteTableWriter>(writer);
        Assert.Throws<InvalidOperationException>(() => writer.Create(request));
        Assert.Throws<InvalidOperationException>(() => writer.Delete(request));
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Build_ServiceMode_InsecureDataDirectory_WriterRefusesAndTheOrchestratorGetsTheVerdict()
    {
        // A temp directory is user-writable (and here not even created): never trusted as service state. The orchestrator audits
        // 1302 and goes Degraded from this report (StartupTests).
        var host = Build(consoleMode: false, sink: new MemoryAuditSink());

        var writer = host.Services.GetRequiredService<IRouteTableWriter>();

        Assert.IsType<RefusingRouteTableWriter>(writer);
        Assert.Equal([DataDirectoryReport.State, DataDirectoryReport.Logs], host.Services.GetRequiredService<DataDirectoryReport>().Insecure);
    }

    [Fact]
    public void Build_ConsoleMode_DataDirectoryIsNeverReportedInsecure()
    {
        var host = Build(consoleMode: true);

        Assert.True(host.Services.GetRequiredService<DataDirectoryReport>().IsSecure);
    }

    [Fact]
    public async Task Build_ConsoleMode_PolicySourceReadsUnprotected()
    {
        Directory.CreateDirectory(_root);
        await File.WriteAllBytesAsync(Path.Combine(_root, "policy.json"), PolicyJsonBuilder.Inert(), TestContext.Current.CancellationToken);
        var host = Build(consoleMode: true);

        var data = await host.Services.GetRequiredService<IPolicySource>().ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal(PolicySourceStatus.Ok, data.Status);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Build_ServiceMode_PolicySourceReadsProtected()
    {
        // A file in a user-writable temp directory is exactly what the protected reader must refuse.
        Directory.CreateDirectory(_root);
        await File.WriteAllBytesAsync(Path.Combine(_root, "policy.json"), PolicyJsonBuilder.Inert(), TestContext.Current.CancellationToken);
        var host = Build(consoleMode: false);

        var data = await host.Services.GetRequiredService<IPolicySource>().ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal(PolicySourceStatus.Untrusted, data.Status);
    }

    [Fact]
    public void Build_ConsoleMode_HasNoEventLogSink()
    {
        var host = Build(consoleMode: true);

        var sinks = host.Services.GetServices<IAuditSink>().Select(s => s.GetType()).ToList();

        Assert.DoesNotContain(typeof(EventLogSink), sinks);
        Assert.Contains(typeof(JsonlAuditSink), sinks);
        Assert.Contains(typeof(RecentEventsRing), sinks);
    }

    // T22: nothing is logged into a logs\ directory that is not trusted (a temp directory never is).
    [Fact]
    public void Build_ServiceMode_UntrustedLogsDirectory_HasEventLogAndRingSinksButNoJsonl()
    {
        var host = Build(consoleMode: false);

        var sinks = host.Services.GetServices<IAuditSink>().Select(s => s.GetType()).ToList();

        Assert.Contains(typeof(EventLogSink), sinks);
        Assert.DoesNotContain(typeof(JsonlAuditSink), sinks);
        Assert.Contains(typeof(RecentEventsRing), sinks);
    }

    [Fact]
    public void Build_AnyMode_SharedInstancesAreSingletons()
    {
        var host = Build(consoleMode: true);
        var sp = host.Services;

        Assert.Same(sp.GetRequiredService<IpcAuditAdapter>(), sp.GetRequiredService<IIpcAuditSink>());
        Assert.Same(sp.GetRequiredService<RecentEventsRing>(), sp.GetServices<IAuditSink>().OfType<RecentEventsRing>().Single());
        Assert.Same(sp.GetRequiredService<ProbeScheduler>(), sp.GetServices<IHostedService>().OfType<ProbeScheduler>().Single());
        Assert.Same(sp.GetRequiredService<TriggerInbox>(), sp.GetRequiredService<TriggerInbox>());
        Assert.Same(sp.GetRequiredService<IPolicyProvider>(), sp.GetRequiredService<IPolicyProvider>());
    }

    [Fact]
    public void Build_AnyMode_StatusStoreStartsAsStarting()
    {
        var host = Build(consoleMode: true);

        var status = host.Services.GetRequiredService<ServiceStatusStore>();

        Assert.Equal(Ntm.Core.State.ServiceState.Starting, status.Current.State);
    }

    [Fact]
    public void Build_PipeOverride_IsUsedByTheServer()
    {
        var host = Build(consoleMode: true, pipeName: "Ntm.Test.Pipe.Override");

        Assert.Equal("Ntm.Test.Pipe.Override", host.Services.GetRequiredService<PipeServerOptions>().PipeName);
    }

    [Fact]
    public void Build_WithoutPipeOverride_UsesTheProductionPipeName()
    {
        var builder = Host.CreateApplicationBuilder();
        builder.Services.AddNtmServiceCore(new ServiceOptions());
        using var host = builder.Build();

        Assert.Equal(Ntm.Contracts.IpcProtocol.PipeName, host.Services.GetRequiredService<PipeServerOptions>().PipeName);
    }

    // sink replaces every audit sink: the real Event Log sink must never receive a test event.
    private IHost Build(bool consoleMode, string pipeName = "Ntm.Test.Pipe.Composition", MemoryAuditSink? sink = null)
    {
        var builder = Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders();
        builder.Services
            .AddNtmServiceCore(new ServiceOptions(), new PipeServerOptions { PipeName = pipeName })
            .AddNtmWindowsAdapters(new NtmPaths(_root), consoleMode);
        if (sink is not null)
        {
            builder.Services.RemoveAll<IAuditSink>();
            builder.Services.AddSingleton<IAuditSink>(sink);
        }

        var host = builder.Build();
        _hosts.Add(host);
        return host;
    }
}
