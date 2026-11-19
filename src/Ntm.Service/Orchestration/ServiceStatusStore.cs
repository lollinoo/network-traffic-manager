namespace Ntm.Service.Orchestration;

// Single writer (orchestrator), many readers (IPC handler): a volatile reference swap of an immutable snapshot.
internal sealed class ServiceStatusStore
{
    private ServiceStatus current;

    public ServiceStatusStore(ServiceStatus initial)
    {
        ArgumentNullException.ThrowIfNull(initial);
        current = initial;
    }

    public ServiceStatus Current => Volatile.Read(ref current);

    public void Publish(ServiceStatus status)
    {
        ArgumentNullException.ThrowIfNull(status);
        Volatile.Write(ref current, status);
    }
}
