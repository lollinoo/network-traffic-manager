namespace Ntm.Core.Codes;

// Exactly the SPEC section 11 status codes plus Ok. Wire names come from WireName.Of (e.g. VPN_STATE_UNKNOWN).
public enum NtmStatusCode
{
    Ok,
    VpnStateUnknown,
    PolicyInvalid,
    NoApproval,
    RouteConflict,
    EnforcementSuspected,
    ProxyUnavailable,
    DnsFailure,
    RollbackIncomplete,
}
