using Microsoft.Extensions.Hosting;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = "NetworkTrafficManager");
await builder.Build().RunAsync().ConfigureAwait(false);
