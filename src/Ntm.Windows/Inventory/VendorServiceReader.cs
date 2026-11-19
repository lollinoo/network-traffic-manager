using System.Runtime.InteropServices;
using Ntm.Core.Inventory;
using Ntm.Windows.Interop;

namespace Ntm.Windows.Inventory;

// Reads the SCM state of the vendor services (SCM_CONNECT + SERVICE_QUERY_STATUS only).
internal static class VendorServiceReader
{
    // Null when the SCM itself cannot be opened (=> VENDOR_SERVICES_UNAVAILABLE). Never throws.
    public static IReadOnlyList<VendorServiceStatus>? Read(IReadOnlyList<string> serviceNames)
    {
        ArgumentNullException.ThrowIfNull(serviceNames);

        var scm = Advapi32.OpenScManager(null, null, Advapi32.ScManagerConnect);
        if (scm == 0)
        {
            return null;
        }

        try
        {
            var result = new List<VendorServiceStatus>(serviceNames.Count);
            foreach (var name in serviceNames)
            {
                result.Add(new VendorServiceStatus(name, Query(scm, name)));
            }

            return result;
        }
        finally
        {
            _ = Advapi32.CloseServiceHandle(scm);
        }
    }

    private static VendorServiceState Query(nint scm, string name)
    {
        var service = Advapi32.OpenService(scm, name, Advapi32.ServiceQueryStatus);
        if (service == 0)
        {
            return Marshal.GetLastPInvokeError() is Advapi32.ErrorServiceDoesNotExist or Advapi32.ErrorInvalidName
                ? VendorServiceState.NotInstalled
                : VendorServiceState.Unavailable;
        }

        try
        {
            var queried = Advapi32.QueryServiceStatusEx(
                service,
                Advapi32.ScStatusProcessInfo,
                out var status,
                (uint)Marshal.SizeOf<Advapi32.ServiceStatusProcess>(),
                out _);

            if (!queried)
            {
                return VendorServiceState.Unavailable;
            }

            // Pending and paused states are transitional: not evidence either way.
            return status.CurrentState switch
            {
                Advapi32.ServiceRunning => VendorServiceState.Running,
                Advapi32.ServiceStopped => VendorServiceState.Stopped,
                _ => VendorServiceState.Unavailable,
            };
        }
        finally
        {
            _ = Advapi32.CloseServiceHandle(service);
        }
    }
}
