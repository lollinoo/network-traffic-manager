using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;

namespace Ntm.Service.Tests.Builders;

// UTF-8 policy JSON for the service tests, fed to the real Core PolicyLoader through FakePolicySource. Every variant uses the
// same policyId, so switching between them across revisions is not a policyId change (which the loader rejects). Active and its
// derivatives are written for the default SnapshotBuilder picture (same interface ids, suffix, gateway and tunnel prefix).
// Mutate any variant with With/Without and a JSON pointer such as "/network/routeExceptions/0/cidr".
internal static class PolicyJsonBuilder
{
    public const string PolicyId = "ntm-x-pilot";
    public const string ApprovalReference = "APPR-0001";
    public const string RouteExceptionId = "route-1";

    // The single route exception: 192.0.2.0/24 via the physical gateway on the physical adapter.
    public const string RouteDestination = "192.0.2.0/24";
    public const string ProbeXId = "probe-x";
    public const string ProbeYId = "probe-y";

    // SPEC 9.1 example (policies/examples/diagnostics-only.json): DiagnosticsOnly, kill switch on, nothing approved.
    public static byte[] Inert(long revision = 1) => Encoding.UTF8.GetBytes($$"""
        {
          "schemaVersion": 1,
          "policyId": "{{PolicyId}}",
          "revision": {{revision.ToString(CultureInfo.InvariantCulture)}},
          "mode": "DiagnosticsOnly",
          "killSwitch": true,
          "authorization": {
            "reference": null,
            "validUntilUtc": null,
            "approvedCapabilities": []
          },
          "network": {
            "requireAuthenticatedDomainNetwork": true,
            "allowedNetworkProfiles": [],
            "approvedInterfaceIds": [],
            "protectedPrefixes": [],
            "routeExceptions": []
          },
          "vpn": {
            "vendor": "Ivanti",
            "requireKnownStateForChanges": true,
            "stopOnConflict": true
          },
          "browser": {
            "managedByGpo": true,
            "proxyExpected": false,
            "approvedProxyEndpoint": null
          },
          "health": {
            "probeIntervalSeconds": 60,
            "probeTimeoutSeconds": 5,
            "targets": []
          },
          "logging": {
            "level": "Information",
            "retentionDays": 30,
            "maxLocalLogMiB": 50
          }
        }
        """);

    // A valid ApprovedRoutes policy: authorization and the route exception valid from nowUtc-1h until nowUtc+30d, kill switch off.
    public static byte[] Active(DateTimeOffset nowUtc, long revision = 1)
        => Approved(revision, killSwitch: false, nowUtc.AddHours(-1), nowUtc.AddDays(30));

    // Valid and parsed, but the authorization and the exception ended an hour before nowUtc: ModeResolver gives DiagnosticsOnly.
    public static byte[] Expired(DateTimeOffset nowUtc, long revision = 1)
        => Approved(revision, killSwitch: false, nowUtc.AddDays(-2), nowUtc.AddHours(-1));

    // Active, but the policy itself carries killSwitch true.
    public static byte[] KillSwitch(DateTimeOffset nowUtc, long revision = 1)
        => Approved(revision, killSwitch: true, nowUtc.AddHours(-1), nowUtc.AddDays(30));

    // Well-formed JSON that the validator rejects: the route exception is the catch-all 0.0.0.0/0.
    public static byte[] Invalid(DateTimeOffset nowUtc, long revision = 1)
        => Active(nowUtc, revision).With("/network/routeExceptions/0/cidr", "0.0.0.0/0");

    // Sets the member or array element at the pointer; a null value writes JSON null.
    public static byte[] With(this byte[] json, string jsonPointerPath, JsonNode? value)
        => Edit(json, jsonPointerPath, (parent, key) =>
        {
            if (parent is JsonArray array)
            {
                array[Index(key)] = value;
            }
            else
            {
                parent.AsObject()[key] = value;
            }
        });

    // Removes the member or array element at the pointer (for MissingField scenarios).
    public static byte[] Without(this byte[] json, string jsonPointerPath)
        => Edit(json, jsonPointerPath, (parent, key) =>
        {
            if (parent is JsonArray array)
            {
                array.RemoveAt(Index(key));
            }
            else
            {
                parent.AsObject().Remove(key);
            }
        });

    private static byte[] Approved(long revision, bool killSwitch, DateTimeOffset validFromUtc, DateTimeOffset validUntilUtc)
    {
        var validFrom = Utc(validFromUtc);
        var validUntil = Utc(validUntilUtc);
        return Encoding.UTF8.GetBytes($$"""
            {
              "schemaVersion": 1,
              "policyId": "{{PolicyId}}",
              "revision": {{revision.ToString(CultureInfo.InvariantCulture)}},
              "mode": "ApprovedRoutes",
              "killSwitch": {{(killSwitch ? "true" : "false")}},
              "authorization": {
                "reference": "{{ApprovalReference}}",
                "validUntilUtc": "{{validUntil}}",
                "approvedCapabilities": ["ApprovedRoutes"]
              },
              "network": {
                "requireAuthenticatedDomainNetwork": true,
                "allowedNetworkProfiles": ["DomainAuthenticated"],
                "approvedInterfaceIds": ["{{SnapshotBuilder.PhysicalId}}"],
                "protectedPrefixes": [
                  { "cidr": "{{SnapshotBuilder.TunnelPrefix}}", "owner": "Y" },
                  { "cidr": "{{SnapshotBuilder.PhysicalPrefix}}", "owner": "X" }
                ],
                "routeExceptions": [
                  {
                    "id": "{{RouteExceptionId}}",
                    "cidr": "{{RouteDestination}}",
                    "scope": "ActiveStore",
                    "interfaceId": "{{SnapshotBuilder.PhysicalId}}",
                    "nextHop": "{{SnapshotBuilder.PhysicalGateway}}",
                    "validFromUtc": "{{validFrom}}",
                    "validUntilUtc": "{{validUntil}}",
                    "approvalReference": "{{ApprovalReference}}"
                  }
                ],
                "expectedDnsSuffixes": ["{{SnapshotBuilder.DnsSuffix}}"],
                "expectedGatewayPrefixes": ["{{SnapshotBuilder.PhysicalPrefix}}"]
              },
              "vpn": {
                "vendor": "Ivanti",
                "requireKnownStateForChanges": true,
                "stopOnConflict": true,
                "adapterIds": ["{{SnapshotBuilder.VpnId}}"]
              },
              "browser": {
                "managedByGpo": true,
                "proxyExpected": false,
                "approvedProxyEndpoint": null
              },
              "health": {
                "probeIntervalSeconds": 60,
                "probeTimeoutSeconds": 5,
                "targets": [
                  {
                    "id": "{{ProbeXId}}",
                    "owner": "X",
                    "protocol": "Https",
                    "host": "x.corp.example.invalid",
                    "port": 443,
                    "path": "/health",
                    "context": "Service",
                    "expect": "Reachable"
                  },
                  {
                    "id": "{{ProbeYId}}",
                    "owner": "Y",
                    "protocol": "Tcp",
                    "host": "198.51.100.10",
                    "port": 443,
                    "context": "Service",
                    "expect": "Reachable"
                  }
                ]
              },
              "logging": {
                "level": "Information",
                "retentionDays": 30,
                "maxLocalLogMiB": 50
              }
            }
            """);
    }

    private static byte[] Edit(byte[] json, string pointer, Action<JsonNode, string> edit)
    {
        var root = JsonNode.Parse(json)!;
        var keys = pointer.Split('/')[1..];
        var parent = root;
        foreach (var key in keys[..^1])
        {
            parent = (parent is JsonArray array ? array[Index(key)] : parent[key])!;
        }

        edit(parent, keys[^1]);
        return Encoding.UTF8.GetBytes(root.ToJsonString());
    }

    private static int Index(string key) => int.Parse(key, CultureInfo.InvariantCulture);

    private static string Utc(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
}
