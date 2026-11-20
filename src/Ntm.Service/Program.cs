using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ntm.Service.Audit;
using Ntm.Service.Hosting;
using Ntm.Service.Ipc;
using Ntm.Service.Orchestration;
using Ntm.Windows;

namespace Ntm.Service;

internal static class Program
{
    private const int FatalExitCode = 1;
    private const int AlreadyRunningExitCode = 2;

    public static async Task<int> Main(string[] args)
    {
        var command = ServiceCommandLine.Parse(args, out var error);
        if (command is null)
        {
            await Console.Error.WriteLineAsync(error).ConfigureAwait(false);
            return ServiceCommandLine.UsageExitCode;
        }

        using var guard = SingleInstanceGuard.TryAcquire();
        if (guard is null)
        {
            await Console.Error.WriteLineAsync("Cannot start: another instance of the service is already running, or its single-instance name is held by another process.").ConfigureAwait(false);
            return AlreadyRunningExitCode;
        }

        try
        {
            using var host = BuildHost(command, args);
            AuditSquatted(guard, host.Services.GetRequiredService<IAuditLog>());
            await host.RunAsync().ConfigureAwait(false);

            // A BackgroundService fault stops the host and sets the process exit code (the SCM restart policy keys on it).
            return Environment.ExitCode;
        }
#pragma warning disable CA1031 // Last resort: any startup or run fault is fatal (exit 1) and must not surface as an unhandled crash dump.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            await Console.Error.WriteLineAsync("Fatal: " + ex.GetType().Name).ConfigureAwait(false);
            return FatalExitCode;
        }
    }

    // The guard runs before the host (and so before IAuditLog) exists: a squatted single-instance name is audited here, once.
    // No caller identity: the squatter is unknown, and the Event Log is readable by every interactive user.
    internal static void AuditSquatted(SingleInstanceGuard guard, IAuditLog audit)
    {
        if (guard.Squatted)
        {
            audit.Write(new AuditEntry(AuditEventId.IpcAccessDenied, AuditSeverity.Warning, "SINGLE_INSTANCE_SQUATTED", Correlation.New()));
        }
    }

    // Service mode only when the SCM started the process and --console was not given. Every other run is console mode: the policy
    // is read Unprotected and the route table is never written. pipe overrides the pipe name (tests only).
    internal static IHost BuildHost(ServiceCommandLine command, string[] args, PipeServerOptions? pipe = null)
    {
        ArgumentNullException.ThrowIfNull(command);

        var consoleMode = command.Console || !WindowsServiceHelpers.IsWindowsService();
        var paths = command.DataDir is { } dataDir ? new NtmPaths(dataDir) : NtmPaths.Default;
        var options = new ServiceOptions();

        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
        {
            Args = args,
            ContentRootPath = AppContext.BaseDirectory,
        });

        builder.Services.Configure<HostOptions>(o =>
        {
            o.ShutdownTimeout = options.ShutdownTimeout;
            o.BackgroundServiceExceptionBehavior = BackgroundServiceExceptionBehavior.StopHost;
        });
        builder.Services.AddNtmServiceCore(options, pipe).AddNtmWindowsAdapters(paths, consoleMode);

        if (consoleMode)
        {
            // Console mode owns its data directory; service mode relies on the MSI-created, ACL-protected one.
            Directory.CreateDirectory(paths.StateDirectory);
            Directory.CreateDirectory(paths.LogsDirectory);
        }
        else
        {
            builder.Services.AddWindowsService(o => o.ServiceName = NtmPaths.ServiceName);
            builder.Services.RemoveAll<IHostLifetime>();
            builder.Services.AddSingleton<IHostLifetime>(sp => new NtmServiceLifetime(
                sp.GetRequiredService<IHostEnvironment>(),
                sp.GetRequiredService<IHostApplicationLifetime>(),
                sp.GetRequiredService<ILoggerFactory>(),
                sp.GetRequiredService<IOptions<HostOptions>>(),
                sp.GetRequiredService<IOptions<WindowsServiceLifetimeOptions>>(),
                sp.GetRequiredService<PowerSignalSource>().Post));
        }

        // Audit goes through IAuditLog only: no default provider (Event Log included) may write. Cleared last because
        // AddWindowsService registers its own Event Log provider.
        builder.Logging.ClearProviders();
        if (consoleMode)
        {
            builder.Logging.AddSimpleConsole();
        }

        return builder.Build();
    }
}
