using Ntm.Core.Policy;

namespace Ntm.Core.Ports;

// Implemented by Ntm.Windows FilePolicySource.
public interface IPolicySource
{
    Task<PolicySourceData> ReadAsync(CancellationToken ct);
}

// Implemented by Ntm.Service.
public interface IAcceptedRevisionStore
{
    AcceptedRevision? Read();

    void Write(AcceptedRevision revision);
}

// Implemented by Core PolicyLoader.
public interface IPolicyProvider
{
    Task<PolicyValidationResult> LoadAsync(CancellationToken ct);
}

// Implemented by Ntm.Windows (registry HKLM\SOFTWARE\Policies\CompanyX\NetworkTrafficManager).
public interface IAdminOverridesSource
{
    AdminOverrides Read();
}
