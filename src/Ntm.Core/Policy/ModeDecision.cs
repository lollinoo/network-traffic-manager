using Ntm.Core.Codes;

namespace Ntm.Core.Policy;

public enum ModeReason { NoPolicy, PolicyInvalid, KillSwitch, AuthorizationExpired, DiagnosticsOnlyConfigured, ModeCapped, Approved }

public sealed record ModeDecision(PolicyMode EffectiveMode, ModeReason Reason, NtmStatusCode Code);
