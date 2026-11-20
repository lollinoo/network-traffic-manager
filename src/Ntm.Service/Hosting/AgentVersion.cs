using System.Reflection;

namespace Ntm.Service.Hosting;

internal static class AgentVersion
{
    public static string Value { get; } = Read();

    private static string Read()
    {
        var version = typeof(AgentVersion).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        return string.IsNullOrWhiteSpace(version) ? "0.0.0" : version;
    }
}
