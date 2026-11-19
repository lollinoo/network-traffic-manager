namespace Ntm.Contracts;

public static class IpcProtocol
{
    // protocol version, independent of the app version
    public const int Version = 1;
    public const string PipeName = "CompanyX.NetworkTrafficManager.v1";
    // SCM name, used by the UI authenticity check
    public const string ServiceName = "NetworkTrafficManager";
    public const int MaxRequestBytes = 64 * 1024;
    public const int MaxResponseBytes = 1024 * 1024;
    public const int MaxProbeIdsPerRequest = 16;
    public const int DefaultPageSize = 50;
    public const int MaxPageSize = 100;
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);
}
