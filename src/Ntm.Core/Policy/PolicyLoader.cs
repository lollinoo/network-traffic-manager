using Ntm.Core.Ports;

namespace Ntm.Core.Policy;

public sealed class PolicyLoader(IPolicySource source, IAcceptedRevisionStore revisions, TimeProvider time) : IPolicyProvider
{
    public async Task<PolicyValidationResult> LoadAsync(CancellationToken ct)
    {
        var data = await source.ReadAsync(ct).ConfigureAwait(false);
        var stored = revisions.Read();
        var now = time.GetUtcNow();
        var result = Load(data, stored, now);

        if (result.Policy is { } policy
            && (stored is null || stored.PolicyId != policy.PolicyId || stored.Revision != policy.Revision || stored.ContentSha256 != policy.ContentSha256))
        {
            revisions.Write(new AcceptedRevision(policy.PolicyId, policy.Revision, policy.ContentSha256, now));
        }

        return result;
    }

    public static PolicyValidationResult Load(PolicySourceData data, AcceptedRevision? lastAccepted, DateTimeOffset nowUtc)
    {
        var failure = data.Status switch
        {
            PolicySourceStatus.NotFound => PolicyErrorCode.PolicyMissing,
            PolicySourceStatus.TooLarge => PolicyErrorCode.PolicyTooLarge,
            PolicySourceStatus.Untrusted => PolicyErrorCode.PolicySourceUntrusted,
            PolicySourceStatus.ReadError => PolicyErrorCode.PolicyReadError,
            _ when data.Signature == SignatureStatus.Invalid => PolicyErrorCode.PolicySignatureInvalid,
            _ => (PolicyErrorCode?)null,
        };
        if (failure is { } code)
        {
            return Rejected(new PolicyIssue(code, IssueSeverity.Error, ""));
        }

        var parsed = PolicyParser.Parse(data.Content.Span);
        return parsed.Document is { } document
            ? PolicyValidator.Validate(document, parsed.ContentSha256, lastAccepted, nowUtc)
            : Rejected(parsed.Error ?? new PolicyIssue(PolicyErrorCode.PolicyMalformed, IssueSeverity.Error, ""));
    }

    private static PolicyValidationResult Rejected(PolicyIssue issue) => new(null, [issue]);
}
