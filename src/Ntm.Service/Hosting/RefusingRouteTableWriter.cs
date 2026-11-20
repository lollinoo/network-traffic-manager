using Ntm.Core.Execution;
using Ntm.Core.Ports;

namespace Ntm.Service.Hosting;

// Console mode: the route table is never written (NFR-08).
internal sealed class RefusingRouteTableWriter : IRouteTableWriter
{
    public RouteWriteResult Create(RouteWriteRequest request) => throw Refused();

    public RouteWriteResult Delete(RouteWriteRequest request) => throw Refused();

    private static InvalidOperationException Refused() => new("route writes disabled");
}
