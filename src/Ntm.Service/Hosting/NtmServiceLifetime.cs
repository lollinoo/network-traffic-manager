using System.ServiceProcess;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Ntm.Service.Hosting;

// Windows Service lifetime that also reports power events (FR-09 sleep/resume).
internal sealed class NtmServiceLifetime : WindowsServiceLifetime
{
    private readonly Action<PowerBroadcastStatus> _onPower;

    public NtmServiceLifetime(
        IHostEnvironment environment,
        IHostApplicationLifetime applicationLifetime,
        ILoggerFactory loggerFactory,
        IOptions<HostOptions> optionsAccessor,
        IOptions<WindowsServiceLifetimeOptions> windowsServiceOptionsAccessor,
        Action<PowerBroadcastStatus> onPower)
        : base(environment, applicationLifetime, loggerFactory, optionsAccessor, windowsServiceOptionsAccessor)
    {
        ArgumentNullException.ThrowIfNull(onPower);
        _onPower = onPower;
        CanHandlePowerEvent = true;
        AutoLog = false;
    }

    protected override bool OnPowerEvent(PowerBroadcastStatus powerStatus)
    {
        try
        {
            _onPower(powerStatus);
        }
#pragma warning disable CA1031 // A power-event callback must never break the SCM notification.
        catch (Exception)
#pragma warning restore CA1031
        {
        }

        return base.OnPowerEvent(powerStatus);
    }
}
