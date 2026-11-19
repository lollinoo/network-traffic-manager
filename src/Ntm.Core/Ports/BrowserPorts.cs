using Ntm.Core.Browser;

namespace Ntm.Core.Ports;

// Implemented by Ntm.Windows.
public interface IEdgePolicyReader
{
    EdgePolicyReport Read(PolicyHive hive);
}
