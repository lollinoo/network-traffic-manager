namespace Ntm.Service.Ipc;

// All members come from the authenticated pipe token, never from the request payload.
public sealed record IpcCaller(string UserSid, int SessionId, bool IsPolicyAdmin, int ClientProcessIdForAudit);
