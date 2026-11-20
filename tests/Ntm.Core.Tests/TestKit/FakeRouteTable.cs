using System.Net;
using Ntm.Core.Execution;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Ports;
using Ntm.Core.Routing;

namespace Ntm.Core.Tests.TestKit;

// In-memory route table: the writer AND the inventory the executor sees, so every Create/Delete shows up in the next captured
// snapshot. Permissive on purpose (it records a bad request instead of refusing it) so a unsafe call is caught by
// AssertInvariants. Routes made by Create get a live age, so the reconciler sees them as young as the clock says.
internal sealed class FakeRouteTable : IRouteTableWriter, INetworkInventory
{
    private const uint NetMgmtProtocol = 3;
    private const uint ManualOrigin = 0;

    private readonly NetworkSnapshot _baseline;
    private readonly TimeProvider _time;
    private readonly List<Entry> _entries;
    private readonly HashSet<RouteKey> _agentKeys = [];
    private readonly List<string> _violations = [];

    public FakeRouteTable(NetworkSnapshot baseline, TimeProvider time)
    {
        _baseline = baseline;
        _time = time;
        _entries = [.. baseline.Routes.Select(r => new Entry(r, null))];
    }

    public sealed record Call(bool IsCreate, RouteWriteRequest Request, RouteWriteStatus Result);

    // When set, every write must be preceded by the matching intent as the last journal record (journal before write).
    public FakeJournal? Journal { get; set; }

    // A non-null status is returned as is and the table is not touched. The script may also mutate the table (a race).
    public Func<RouteWriteRequest, RouteWriteStatus?>? CreateScript { get; set; }

    public Func<RouteWriteRequest, RouteWriteStatus?>? DeleteScript { get; set; }

    // Destinations that something else (the VPN) removes right after a successful Create (T05).
    public HashSet<Cidr> VanishAfterCreate { get; } = [];

    public bool CaptureComplete { get; set; } = true;

    public int Captures { get; private set; }

    public List<Call> Calls { get; } = [];

    public IEnumerable<RouteWriteRequest> Creates => Calls.Where(c => c.IsCreate).Select(c => c.Request);

    public IEnumerable<RouteWriteRequest> Deletes => Calls.Where(c => !c.IsCreate).Select(c => c.Request);

    public IReadOnlyList<RouteEntry> Routes => [.. _entries.Select(Materialize)];

    // The current table as a snapshot, without counting as a capture.
    public NetworkSnapshot Snapshot() => _baseline with
    {
        CapturedUtc = _time.GetUtcNow(),
        Complete = CaptureComplete,
        Routes = [.. _entries.Select(Materialize)],
    };

    public Task<NetworkSnapshot> CaptureAsync(CaptureOptions options, CancellationToken ct)
    {
        Captures++;
        return Task.FromResult(Snapshot());
    }

    public bool Has(RouteKey key) => _entries.Any(e => KeyOf(e.Route) == key);

    // A route that predates the agent and is not ours (default age one hour).
    public void AddForeignRoute(string destination, string nextHop, ulong luid, uint metric = 0) =>
        _entries.Add(new Entry(RouteFor(Cidr.Parse(destination), IPAddress.Parse(nextHop), luid, metric, 3600), null));

    // A route the agent owns (as if it had applied it just now): deleting it is legitimate.
    public void AddAgentRoute(RouteKey key, ulong luid, uint metric = 0)
    {
        _entries.Add(new Entry(RouteFor(key.Destination, key.NextHop, luid, metric, 0), _time.GetUtcNow()));
        _agentKeys.Add(key);
    }

    // Somebody else removes it.
    public void Remove(RouteKey key) => _entries.RemoveAll(e => KeyOf(e.Route) == key);

    // Somebody else deletes and recreates it: same key, young age, not ours.
    public void Replace(RouteKey key, uint metric = 0)
    {
        var old = _entries.Single(e => KeyOf(e.Route) == key);
        _entries.Remove(old);
        _entries.Add(new Entry(old.Route with { Metric = metric, AgeSeconds = 0 }, _time.GetUtcNow()));
    }

    public RouteWriteResult Create(RouteWriteRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        CheckJournalBefore(request, JournalRecordKind.AddIntent);
        var scripted = CreateScript?.Invoke(request);
        var status = scripted ?? DoCreate(request);
        Calls.Add(new Call(true, request, status));
        return new RouteWriteResult(status, status == RouteWriteStatus.Ok ? 0 : (int)status);
    }

    public RouteWriteResult Delete(RouteWriteRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        CheckJournalBefore(request, JournalRecordKind.DeleteIntent);
        var scripted = DeleteScript?.Invoke(request);
        var status = scripted ?? DoDelete(request);
        Calls.Add(new Call(false, request, status));
        return new RouteWriteResult(status, status == RouteWriteStatus.Ok ? 0 : (int)status);
    }

    // Teardown invariant: nothing but IPv4 /8-/32 was ever written, only keys this agent created were deleted, and every write
    // followed its journal intent.
    public void AssertInvariants()
    {
        foreach (var call in Calls)
        {
            var request = call.Request;
            if (!request.Destination.IsIpv4 || request.Destination.PrefixLength < RouteSafety.MinIpv4PrefixLength)
            {
                Assert.Fail($"{(call.IsCreate ? "Create" : "Delete")} of {request.Destination} (IPv6, /0 or prefix < 8)");
            }

            if (!call.IsCreate && !_agentKeys.Contains(KeyOf(request)))
            {
                Assert.Fail($"Delete of the non-owned route {request.Destination} via {request.NextHop}");
            }
        }

        Assert.Empty(_violations);
    }

    private RouteWriteStatus DoCreate(RouteWriteRequest request)
    {
        if (_baseline.InterfaceByLuid(request.InterfaceLuid) is null)
        {
            return RouteWriteStatus.InvalidParameter;
        }

        if (_entries.Any(e => e.Route.InterfaceLuid == request.InterfaceLuid && e.Route.Destination == request.Destination
            && e.Route.NextHop.Equals(request.NextHop)))
        {
            return RouteWriteStatus.AlreadyExists;
        }

        var key = KeyOf(request);
        _agentKeys.Add(key);
        if (!VanishAfterCreate.Contains(request.Destination))
        {
            _entries.Add(new Entry(RouteFor(request.Destination, request.NextHop, request.InterfaceLuid, request.Metric, 0), _time.GetUtcNow()));
        }

        return RouteWriteStatus.Ok;
    }

    private RouteWriteStatus DoDelete(RouteWriteRequest request) =>
        _entries.RemoveAll(e => e.Route.InterfaceLuid == request.InterfaceLuid && e.Route.Destination == request.Destination
            && e.Route.NextHop.Equals(request.NextHop)) > 0
            ? RouteWriteStatus.Ok
            : RouteWriteStatus.NotFound;

    private void CheckJournalBefore(RouteWriteRequest request, JournalRecordKind intent)
    {
        if (Journal is null)
        {
            return;
        }

        var last = Journal.Records.LastOrDefault();
        if (last is not { } record || record.Kind != intent || record.Destination != request.Destination
            || record.NextHop is null || !record.NextHop.Equals(request.NextHop) || record.InterfaceLuid != request.InterfaceLuid)
        {
            _violations.Add($"{request.Destination} was written without its {intent} as the last journal record (last: {last?.Kind})");
        }
    }

    private RouteKey KeyOf(RouteWriteRequest request) =>
        new(_baseline.InterfaceByLuid(request.InterfaceLuid)?.Id ?? Guid.Empty, request.Destination, request.NextHop);

    private RouteKey KeyOf(RouteEntry route) =>
        new(_baseline.InterfaceByLuid(route.InterfaceLuid)?.Id ?? Guid.Empty, route.Destination, route.NextHop);

    private RouteEntry Materialize(Entry entry) => entry.CreatedUtc is { } created
        ? entry.Route with { AgeSeconds = (uint)Math.Max(0, (_time.GetUtcNow() - created).TotalSeconds) }
        : entry.Route;

    private static RouteEntry RouteFor(Cidr destination, IPAddress nextHop, ulong luid, uint metric, uint ageSeconds) =>
        new(destination, nextHop, luid, metric, NetMgmtProtocol, ManualOrigin, ageSeconds, false, false, false);

    private sealed record Entry(RouteEntry Route, DateTimeOffset? CreatedUtc);
}
