using Ntm.Core.Browser;
using Ntm.Core.Ports;

namespace Ntm.Service.Tests.Fakes;

// Fixed Edge policy state. Starts as "no Edge policy key"; Report is returned with the requested hive.
public sealed class FakeEdgePolicyReader : IEdgePolicyReader
{
    private EdgePolicyReport _report = new(PolicyHive.Machine, false, false, null, null, false, null, null, null, []);
    private int _readCount;

    public int ReadCount => Volatile.Read(ref _readCount);

    public EdgePolicyReport Report
    {
        get => Volatile.Read(ref _report);
        set => Volatile.Write(ref _report, value);
    }

    // ProxySettings with a fixed_servers proxy at host:port.
    public void ConfigureProxy(string hostPort)
        => Report = Report with { KeyPresent = true, ProxySettingsPresent = true, ProxyMode = "fixed_servers", ProxyServer = hostPort };

    public EdgePolicyReport Read(PolicyHive hive)
    {
        Interlocked.Increment(ref _readCount);
        return Report with { Hive = hive };
    }
}
