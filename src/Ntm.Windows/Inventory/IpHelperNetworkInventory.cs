using System.Globalization;
using Ntm.Core.Inventory;
using Ntm.Core.Ports;
using Ntm.Windows.Dns;
using Ntm.Windows.Identity;
using Ntm.Windows.Interop;

namespace Ntm.Windows.Inventory;

// Read-only network inventory from IP Helper (adapters, interface table, forwarding table), the NRPT registry, the Network List
// Manager and the vendor service/event evidence (FR-01). Failures become CaptureErrors codes, never exceptions; only cancellation
// is thrown. The four IP Helper reads are separate calls, so a change can land between them: the caller compares generations.
public sealed class IpHelperNetworkInventory(TimeProvider time) : INetworkInventory
{
    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));

    public Task<NetworkSnapshot> CaptureAsync(CaptureOptions options, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(options);

        // The NLM join can wait seconds: keep the caller's thread free.
        return Task.Run(() => Capture(options, ct), ct);
    }

    private NetworkSnapshot Capture(CaptureOptions options, CancellationToken ct)
    {
        var captured = _time.GetUtcNow();
        var errors = new List<string>();
        var complete = true;

        ct.ThrowIfCancellationRequested();
        var adapters = AdapterReader.Read();
        complete &= Failed(adapters.Status, "ADAPTERS_FAILED", errors);

        // Only enriches the interfaces (filter modules become diff noise): a failure is reported but leaves the snapshot complete.
        ct.ThrowIfCancellationRequested();
        var ifRows = IfRowReader.Read();
        HashSet<ulong>? filterLuids = null;
        if (ifRows.Status == Win32Error.Success)
        {
            filterLuids = [.. ifRows.Rows.Where(r => r.FilterInterface).Select(r => r.Luid)];
        }
        else
        {
            errors.Add(string.Create(CultureInfo.InvariantCulture, $"FILTER_FLAGS_UNAVAILABLE:{ifRows.Status}"));
        }

        ct.ThrowIfCancellationRequested();
        var ipv4 = InterfaceTableReader.Read(SockAddr.AfInet);
        complete &= Failed(ipv4.Status, "IFTABLE_FAILED:IPV4", errors);
        var ipv6 = InterfaceTableReader.Read(SockAddr.AfInet6);
        complete &= Failed(ipv6.Status, "IFTABLE_FAILED:IPV6", errors);

        ct.ThrowIfCancellationRequested();
        var routeRead = RouteTableReader.Read();
        complete &= Failed(routeRead.Status, "ROUTES_FAILED", errors);
        var (routes, nonCanonical) = SnapshotMapper.MapRoutes(routeRead.Routes);
        if (nonCanonical)
        {
            errors.Add("ROUTE_NONCANONICAL");
        }

        ct.ThrowIfCancellationRequested();
        var nrpt = new NrptRegistryReader().Read(errors);

        ct.ThrowIfCancellationRequested();
        var categories = NlmCategoryReader.Read();
        if (categories is null)
        {
            errors.Add("CATEGORY_UNAVAILABLE");
        }

        ct.ThrowIfCancellationRequested();
        var services = ReadVendorServices(options, errors);
        var events = ReadVendorEvents(options, captured, errors);

        return new NetworkSnapshot(
            NetworkSnapshot.CurrentSchemaVersion, captured, options.Context, complete, errors,
            SnapshotMapper.MapInterfaces(adapters.Adapters, ipv4.Rows, ipv6.Rows, categories, filterLuids), routes,
            SnapshotMapper.MapSearchSuffixes(adapters.Adapters), nrpt, services, events);
    }

    // Records "<code>:<status>" and returns false for a failed status.
    private static bool Failed(int status, string code, List<string> errors)
    {
        if (status == Win32Error.Success)
        {
            return true;
        }

        errors.Add(string.Create(CultureInfo.InvariantCulture, $"{code}:{status}"));
        return false;
    }

    // Not requested (no names) is "not captured", not an error.
    private static IReadOnlyList<VendorServiceStatus>? ReadVendorServices(CaptureOptions options, List<string> errors)
    {
        if (options.VendorServiceNames.Count == 0)
        {
            return null;
        }

        var services = VendorServiceReader.Read(options.VendorServiceNames);
        if (services is null)
        {
            errors.Add("VENDOR_SERVICES_UNAVAILABLE");
        }

        return services;
    }

    private static IReadOnlyList<VendorEvent>? ReadVendorEvents(CaptureOptions options, DateTimeOffset now, List<string> errors)
    {
        if (!options.IncludeVendorEvents)
        {
            return null;
        }

        var events = VendorEventReader.Read(now);
        if (events is null)
        {
            errors.Add("VENDOR_EVENTS_UNAVAILABLE");
        }

        return events;
    }
}
