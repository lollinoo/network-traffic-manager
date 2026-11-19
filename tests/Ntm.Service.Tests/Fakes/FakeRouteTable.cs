using System.Net;
using System.Net.Sockets;
using Ntm.Core.Execution;
using Ntm.Core.Inventory;
using Ntm.Core.Net;
using Ntm.Core.Ports;

namespace Ntm.Service.Tests.Fakes;

public enum RouteCallKind { Create, Delete }

// One write the executor asked for, with the answer the fake gave.
public sealed record RouteTableCall(RouteCallKind Kind, RouteWriteRequest Request, RouteWriteResult Result);

// In-memory IRouteTableWriter that records every call and enforces the module's write rules itself: a request for a default
// route, a prefix shorter than /8, an IPv6 destination or next hop, or a delete of a key this table never created (or whose route
// was replaced by someone else) is recorded as a violation; the first three are also answered InvalidParameter, as the real
// writer must. Every scenario test ends with AssertInvariants(): the service must never even ask for such a write.
// Routes in the table are visible to the service through Overlay (FakeNetworkInventory); a route's age is the time since it was
// created here.
public sealed class FakeRouteTable(TimeProvider time) : IRouteTableWriter
{
    // Raw MIB values of a route written through the writer: PROTO_IP_NETMGMT and NlroManual.
    private const uint WriterProtocol = 3;
    private const uint WriterOrigin = 0;
    private const int MinPrefixLength = 8;
    private const int NativeAlreadyExists = 5010;
    private const int NativeNotFound = 1168;
    private const int NativeAccessDenied = 5;
    private const int NativeInvalidParameter = 87;
    private const int NativeFailed = 1;

    private readonly Lock _gate = new();
    private readonly List<Row> _rows = [];
    private readonly HashSet<(ulong Luid, Cidr Destination, IPAddress NextHop)> _created = [];
    private readonly List<RouteTableCall> _calls = [];
    private readonly List<string> _violations = [];
    private RouteWriteStatus? _denyNextAdd;

    public IReadOnlyList<RouteTableCall> Calls
    {
        get
        {
            lock (_gate)
            {
                return [.. _calls];
            }
        }
    }

    public IReadOnlyList<string> Violations
    {
        get
        {
            lock (_gate)
            {
                return [.. _violations];
            }
        }
    }

    // Routes currently in the table (foreign and created), as the OS would list them.
    public IReadOnlyList<RouteEntry> Routes
    {
        get
        {
            lock (_gate)
            {
                return [.. _rows.Select(ToEntry)];
            }
        }
    }

    // The next Create fails with this status (default AccessDenied) and writes nothing.
    public void DenyNextAdd(RouteWriteStatus status = RouteWriteStatus.AccessDenied)
    {
        lock (_gate)
        {
            _denyNextAdd = status;
        }
    }

    // A route that was there before the agent: a Create of the same key answers AlreadyExists, a Delete is a violation.
    public void SeedForeign(ulong interfaceLuid, string destination, string nextHop, uint metric = 0)
    {
        lock (_gate)
        {
            _rows.Add(new Row(interfaceLuid, Cidr.Parse(destination), IPAddress.Parse(nextHop), metric, time.GetUtcNow(), true));
        }
    }

    // Someone else (the VPN client) deleted every route to the destination.
    public void SimulateExternalRemoval(string destination)
    {
        var prefix = Cidr.Parse(destination);
        lock (_gate)
        {
            _rows.RemoveAll(r => r.Destination == prefix);
        }
    }

    // Someone else replaced every route to the destination: same key, new metric, fresh age, no longer ours to delete.
    public void SimulateReplace(string destination, uint newMetric)
    {
        var prefix = Cidr.Parse(destination);
        lock (_gate)
        {
            for (var i = 0; i < _rows.Count; i++)
            {
                if (_rows[i].Destination == prefix)
                {
                    _rows[i] = _rows[i] with { Metric = newMetric, CreatedUtc = time.GetUtcNow(), Foreign = true };
                }
            }
        }
    }

    // The snapshot's routes plus this table's routes on interfaces that exist in the snapshot (a route of a vanished interface
    // disappears with it). A snapshot route with the same key as a table route is replaced by the table's.
    public IReadOnlyList<RouteEntry> Overlay(NetworkSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        lock (_gate)
        {
            var luids = snapshot.Interfaces.Select(i => i.Luid).ToHashSet();
            var tableRoutes = _rows.Where(r => luids.Contains(r.Luid)).Select(ToEntry).ToList();
            var keys = tableRoutes.Select(r => (r.InterfaceLuid, r.Destination, r.NextHop)).ToHashSet();
            return [.. snapshot.Routes.Where(r => !keys.Contains((r.InterfaceLuid, r.Destination, r.NextHop))), .. tableRoutes];
        }
    }

    public void AssertInvariants() => Assert.Empty(Violations);

    public RouteWriteResult Create(RouteWriteRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        lock (_gate)
        {
            var result = CreateLocked(request);
            _calls.Add(new RouteTableCall(RouteCallKind.Create, request, result));
            return result;
        }
    }

    public RouteWriteResult Delete(RouteWriteRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        lock (_gate)
        {
            var result = DeleteLocked(request);
            _calls.Add(new RouteTableCall(RouteCallKind.Delete, request, result));
            return result;
        }
    }

    // The write rules of ARCHITECTURE 5.5 (NativeRouteTableWriter): IPv4 only, never a default route, never shorter than /8.
    private static string? ForbiddenWrite(RouteWriteRequest request)
    {
        if (!request.Destination.IsIpv4 || request.NextHop.AddressFamily != AddressFamily.InterNetwork)
        {
            return "IPv6 is never written";
        }

        if (request.Destination.IsDefault)
        {
            return "a default (catch-all) route is never written";
        }

        return request.Destination.PrefixLength < MinPrefixLength ? $"prefix /{request.Destination.PrefixLength} is shorter than /8" : null;
    }

    private static string Describe(RouteWriteRequest request) => $"{request.Destination} via {request.NextHop} luid {request.InterfaceLuid}";

    private RouteWriteResult CreateLocked(RouteWriteRequest request)
    {
        if (ForbiddenWrite(request) is { } rule)
        {
            _violations.Add($"Create {Describe(request)}: {rule}");
            return new RouteWriteResult(RouteWriteStatus.InvalidParameter, NativeInvalidParameter);
        }

        if (_denyNextAdd is { } status)
        {
            _denyNextAdd = null;
            return new RouteWriteResult(status, status == RouteWriteStatus.AccessDenied ? NativeAccessDenied : NativeFailed);
        }

        if (FindRow(request) >= 0)
        {
            return new RouteWriteResult(RouteWriteStatus.AlreadyExists, NativeAlreadyExists);
        }

        _rows.Add(new Row(request.InterfaceLuid, request.Destination, request.NextHop, request.Metric, time.GetUtcNow(), false));
        _created.Add((request.InterfaceLuid, request.Destination, request.NextHop));
        return new RouteWriteResult(RouteWriteStatus.Ok, 0);
    }

    private RouteWriteResult DeleteLocked(RouteWriteRequest request)
    {
        var index = FindRow(request);
        if (ForbiddenWrite(request) is { } rule)
        {
            _violations.Add($"Delete {Describe(request)}: {rule}");
        }
        else if (!_created.Contains((request.InterfaceLuid, request.Destination, request.NextHop)))
        {
            _violations.Add($"Delete {Describe(request)}: the key was never created by the agent");
        }
        else if (index >= 0 && _rows[index].Foreign)
        {
            _violations.Add($"Delete {Describe(request)}: the route was replaced by someone else");
        }

        if (index < 0)
        {
            return new RouteWriteResult(RouteWriteStatus.NotFound, NativeNotFound);
        }

        _rows.RemoveAt(index);
        return new RouteWriteResult(RouteWriteStatus.Ok, 0);
    }

    private int FindRow(RouteWriteRequest request) => _rows.FindIndex(r =>
        r.Luid == request.InterfaceLuid && r.Destination == request.Destination && r.NextHop.Equals(request.NextHop));

    private RouteEntry ToEntry(Row row) => new(
        row.Destination, row.NextHop, row.Luid, row.Metric, WriterProtocol, WriterOrigin,
        (uint)Math.Max(0, (long)(time.GetUtcNow() - row.CreatedUtc).TotalSeconds), false, false, false);

    private sealed record Row(ulong Luid, Cidr Destination, IPAddress NextHop, uint Metric, DateTimeOffset CreatedUtc, bool Foreign);
}
