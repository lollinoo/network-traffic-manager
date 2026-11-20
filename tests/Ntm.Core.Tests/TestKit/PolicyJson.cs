using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;

namespace Ntm.Core.Tests.TestKit;

// UTF-8 policy JSON for parser, validator and loader tests. Mutate with With/Without, which take JSON pointers
// such as "/network/routeExceptions/0/cidr".
internal static class PolicyJson
{
    // docs/SPECIFICATION.md section 9.1 example, verbatim.
    public static byte[] Spec91() => Encoding.UTF8.GetBytes("""
        {
          "schemaVersion": 1,
          "policyId": "ntm-x-pilot",
          "revision": 1,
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

    // The same policy as PolicyFactory.Active(nowUtc), as JSON.
    public static byte[] Active(DateTimeOffset? nowUtc = null)
    {
        var now = nowUtc ?? PolicyFactory.DefaultNowUtc;
        var validFrom = Utc(now.AddHours(-1));
        var validUntil = Utc(now.AddDays(30));
        return Encoding.UTF8.GetBytes($$"""
            {
              "schemaVersion": 1,
              "policyId": "{{PolicyFactory.DefaultPolicyId}}",
              "revision": 1,
              "mode": "ApprovedRoutes",
              "killSwitch": false,
              "authorization": {
                "reference": "{{PolicyFactory.ApprovalReference}}",
                "validUntilUtc": "{{validUntil}}",
                "approvedCapabilities": ["ApprovedRoutes"]
              },
              "network": {
                "requireAuthenticatedDomainNetwork": true,
                "allowedNetworkProfiles": ["DomainAuthenticated"],
                "approvedInterfaceIds": ["{{PolicyFactory.ApprovedInterfaceId}}"],
                "protectedPrefixes": [
                  { "cidr": "{{PolicyFactory.ProtectedY}}", "owner": "Y" },
                  { "cidr": "{{PolicyFactory.ProtectedX}}", "owner": "X" }
                ],
                "routeExceptions": [
                  {
                    "id": "{{PolicyFactory.RouteExceptionId}}",
                    "cidr": "{{PolicyFactory.RouteDestination}}",
                    "scope": "ActiveStore",
                    "interfaceId": "{{PolicyFactory.ApprovedInterfaceId}}",
                    "nextHop": "{{PolicyFactory.NextHop}}",
                    "validFromUtc": "{{validFrom}}",
                    "validUntilUtc": "{{validUntil}}",
                    "approvalReference": "{{PolicyFactory.ApprovalReference}}"
                  }
                ],
                "expectedDnsSuffixes": ["{{PolicyFactory.DnsSuffix}}"],
                "expectedGatewayPrefixes": ["{{PolicyFactory.GatewayPrefix}}"]
              },
              "vpn": {
                "vendor": "Ivanti",
                "requireKnownStateForChanges": true,
                "stopOnConflict": true,
                "adapterIds": ["{{PolicyFactory.VpnAdapterId}}"]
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
                    "id": "probe-x",
                    "owner": "X",
                    "protocol": "Https",
                    "host": "x.corp.example.invalid",
                    "port": 443,
                    "path": "/health",
                    "context": "Service",
                    "expect": "Reachable"
                  },
                  {
                    "id": "probe-y",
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
