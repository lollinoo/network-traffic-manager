using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using Ntm.Core.Codes;
using Ntm.Core.Policy;
using Ntm.Core.Ports;
using Ntm.Core.Tests.TestKit;

namespace Ntm.Core.Tests.Policy;

public class PolicyLoaderTests
{
    private static readonly DateTimeOffset Now = PolicyFactory.DefaultNowUtc;

    private static PolicySourceData Ok(byte[] content, SignatureStatus signature = SignatureStatus.NotPresent)
        => new(PolicySourceStatus.Ok, content, signature);

    private static PolicySourceData Failed(PolicySourceStatus status, byte[]? content = null, SignatureStatus signature = SignatureStatus.NotPresent)
        => new(status, content ?? [], signature);

    private static string Sha256Hex(byte[] content) => Convert.ToHexStringLower(SHA256.HashData(content));

    private static AcceptedRevision Stored(string policyId = PolicyFactory.DefaultPolicyId, long revision = 1, string sha = "stored-sha")
        => new(policyId, revision, sha, Now.AddDays(-1));

    private static (PolicyLoader Loader, FakeSource Source, FakeRevisionStore Store, FakeTimeProvider Time) Create(
        PolicySourceData data, AcceptedRevision? stored = null)
    {
        var source = new FakeSource(data);
        var store = new FakeRevisionStore(stored);
        var time = new FakeTimeProvider(Now);
        return (new PolicyLoader(source, store, time), source, store, time);
    }

    [Fact]
    public void Load_NotFound_PolicyMissingWithNoApprovalCode()
    {
        var result = PolicyLoader.Load(Failed(PolicySourceStatus.NotFound), null, Now);

        Assert.False(result.IsValid);
        Assert.Null(result.Policy);
        Assert.True(result.IsMissing);
        Assert.Equal(NtmStatusCode.NoApproval, result.Code);
        AssertSingleError(result, PolicyErrorCode.PolicyMissing);
    }

    [Theory]
    [InlineData(PolicySourceStatus.TooLarge, PolicyErrorCode.PolicyTooLarge)]
    [InlineData(PolicySourceStatus.Untrusted, PolicyErrorCode.PolicySourceUntrusted)]
    [InlineData(PolicySourceStatus.ReadError, PolicyErrorCode.PolicyReadError)]
    public void Load_FailedSourceStatus_MappedErrorEvenWithValidContent(PolicySourceStatus status, PolicyErrorCode expected)
    {
        var result = PolicyLoader.Load(Failed(status, PolicyJson.Spec91()), null, Now);

        Assert.False(result.IsValid);
        Assert.False(result.IsMissing);
        Assert.Equal(NtmStatusCode.PolicyInvalid, result.Code);
        AssertSingleError(result, expected);
    }

    [Fact]
    public void Load_SignatureInvalid_PolicySignatureInvalid()
    {
        var result = PolicyLoader.Load(Ok(PolicyJson.Spec91(), SignatureStatus.Invalid), null, Now);

        Assert.False(result.IsValid);
        Assert.Equal(NtmStatusCode.PolicyInvalid, result.Code);
        AssertSingleError(result, PolicyErrorCode.PolicySignatureInvalid);
    }

    [Fact]
    public void Load_StatusNotFoundWithInvalidSignature_StatusWins()
    {
        var result = PolicyLoader.Load(Failed(PolicySourceStatus.NotFound, signature: SignatureStatus.Invalid), null, Now);

        AssertSingleError(result, PolicyErrorCode.PolicyMissing);
    }

    [Theory]
    [InlineData(SignatureStatus.NotPresent)]
    [InlineData(SignatureStatus.Valid)]
    public void Load_Spec91Bytes_Valid(SignatureStatus signature)
    {
        var bytes = PolicyJson.Spec91();

        var result = PolicyLoader.Load(Ok(bytes, signature), null, Now);

        Assert.True(result.IsValid);
        Assert.Equal(NtmStatusCode.Ok, result.Code);
        Assert.Equal("ntm-x-pilot", result.Policy!.PolicyId);
        Assert.Equal(Sha256Hex(bytes), result.Policy.ContentSha256);
    }

    [Fact]
    public void Load_MalformedJson_InvalidWithoutPolicy()
    {
        var result = PolicyLoader.Load(Ok(Encoding.UTF8.GetBytes("{")), null, Now);

        Assert.False(result.IsValid);
        Assert.False(result.IsMissing);
        Assert.Equal(NtmStatusCode.PolicyInvalid, result.Code);
        AssertSingleError(result, PolicyErrorCode.PolicyMalformed);
    }

    [Fact]
    public void Load_InvalidDocument_ValidatorIssuesReturned()
    {
        var result = PolicyLoader.Load(Ok(PolicyJson.Spec91().With("/revision", 0)), null, Now);

        Assert.False(result.IsValid);
        Assert.Contains(result.Issues, i => i.Code == PolicyErrorCode.RevisionInvalid && i.Severity == IssueSeverity.Error);
    }

    [Fact]
    public void Load_LowerRevisionThanLastAccepted_RevisionDowngrade()
    {
        var result = PolicyLoader.Load(Ok(PolicyJson.Spec91()), Stored(revision: 2), Now);

        Assert.False(result.IsValid);
        Assert.Contains(result.Issues, i => i.Code == PolicyErrorCode.RevisionDowngrade);
    }

    [Fact]
    public void Load_ExpiredRouteException_JudgedAgainstGivenNowOnly()
    {
        var bytes = PolicyJson.Active(Now);
        var afterExpiry = Now.AddDays(31);

        var beforeExpiry = PolicyLoader.Load(Ok(bytes), null, Now);
        var result = PolicyLoader.Load(Ok(bytes), null, afterExpiry);

        Assert.True(beforeExpiry.IsValid);
        Assert.DoesNotContain(beforeExpiry.Issues, i => i.Code == PolicyErrorCode.RouteExceptionExpired);
        Assert.True(result.IsValid);
        Assert.Contains(result.Issues, i => i.Code == PolicyErrorCode.RouteExceptionExpired && i.Severity == IssueSeverity.Warning);
    }

    [Fact]
    public async Task LoadAsync_ValidPolicy_WritesAcceptedRevisionStampedWithClock()
    {
        var bytes = PolicyJson.Spec91();
        var (loader, _, store, time) = Create(Ok(bytes));
        time.SetUtcNow(Now.AddHours(3));

        var result = await loader.LoadAsync(TestContext.Current.CancellationToken);

        Assert.True(result.IsValid);
        var written = Assert.Single(store.Writes);
        Assert.Equal(new AcceptedRevision("ntm-x-pilot", 1, Sha256Hex(bytes), Now.AddHours(3)), written);
    }

    [Fact]
    public async Task LoadAsync_PassesCancellationTokenToSource()
    {
        using var cts = new CancellationTokenSource();
        var (loader, source, _, _) = Create(Ok(PolicyJson.Spec91()));

        await loader.LoadAsync(cts.Token);

        Assert.Equal(cts.Token, source.LastToken);
    }

    [Fact]
    public async Task LoadAsync_NotFound_MissingAndNothingWritten()
    {
        var (loader, _, store, _) = Create(Failed(PolicySourceStatus.NotFound));

        var result = await loader.LoadAsync(TestContext.Current.CancellationToken);

        Assert.True(result.IsMissing);
        Assert.Empty(store.Writes);
    }

    [Theory]
    [InlineData(PolicySourceStatus.TooLarge)]
    [InlineData(PolicySourceStatus.Untrusted)]
    [InlineData(PolicySourceStatus.ReadError)]
    public async Task LoadAsync_FailedSource_NothingWritten(PolicySourceStatus status)
    {
        var (loader, _, store, _) = Create(Failed(status, PolicyJson.Spec91()));

        var result = await loader.LoadAsync(TestContext.Current.CancellationToken);

        Assert.False(result.IsValid);
        Assert.Empty(store.Writes);
    }

    [Fact]
    public async Task LoadAsync_SignatureInvalid_NothingWritten()
    {
        var (loader, _, store, _) = Create(Ok(PolicyJson.Spec91(), SignatureStatus.Invalid));

        var result = await loader.LoadAsync(TestContext.Current.CancellationToken);

        Assert.False(result.IsValid);
        Assert.Empty(store.Writes);
    }

    [Fact]
    public async Task LoadAsync_InvalidPolicy_NothingWritten()
    {
        var (loader, _, store, _) = Create(Ok(PolicyJson.Spec91().With("/revision", 0)));

        var result = await loader.LoadAsync(TestContext.Current.CancellationToken);

        Assert.False(result.IsValid);
        Assert.Empty(store.Writes);
    }

    [Fact]
    public async Task LoadAsync_StoredRevisionHigher_RejectedAndNothingWritten()
    {
        var (loader, _, store, _) = Create(Ok(PolicyJson.Spec91()), Stored(revision: 5));

        var result = await loader.LoadAsync(TestContext.Current.CancellationToken);

        Assert.False(result.IsValid);
        Assert.Contains(result.Issues, i => i.Code == PolicyErrorCode.RevisionDowngrade);
        Assert.Empty(store.Writes);
    }

    [Fact]
    public async Task LoadAsync_SameRevisionAlreadyStored_NotWrittenAgain()
    {
        var bytes = PolicyJson.Spec91();
        var (loader, _, store, _) = Create(Ok(bytes), Stored(sha: Sha256Hex(bytes)));

        var result = await loader.LoadAsync(TestContext.Current.CancellationToken);

        Assert.True(result.IsValid);
        Assert.Empty(store.Writes);
    }

    [Fact]
    public async Task LoadAsync_NewerRevision_WrittenOverStored()
    {
        var bytes = PolicyJson.Spec91().With("/revision", 2);
        var (loader, _, store, _) = Create(Ok(bytes), Stored());

        var result = await loader.LoadAsync(TestContext.Current.CancellationToken);

        Assert.True(result.IsValid);
        var written = Assert.Single(store.Writes);
        Assert.Equal(2, written.Revision);
        Assert.Equal(Sha256Hex(bytes), written.ContentSha256);
    }

    [Fact]
    public async Task LoadAsync_DifferentPolicyId_RejectedAndStoredRevisionKept()
    {
        var (loader, _, store, _) = Create(Ok(PolicyJson.Spec91()), Stored(policyId: "ntm-other"));

        var result = await loader.LoadAsync(TestContext.Current.CancellationToken);

        Assert.False(result.IsValid);
        Assert.Contains(result.Issues, i => i.Code == PolicyErrorCode.PolicyIdChanged && i.Severity == IssueSeverity.Error);
        Assert.Empty(store.Writes);
    }

    [Fact]
    public async Task LoadAsync_ClockPastRouteExpiry_ExpiryWarnedAndPolicyStillAccepted()
    {
        var (loader, _, store, time) = Create(Ok(PolicyJson.Active(Now)));
        time.SetUtcNow(Now.AddDays(31));

        var result = await loader.LoadAsync(TestContext.Current.CancellationToken);

        Assert.True(result.IsValid);
        Assert.Contains(result.Issues, i => i.Code == PolicyErrorCode.RouteExceptionExpired && i.Severity == IssueSeverity.Warning);
        Assert.Equal(Now.AddDays(31), Assert.Single(store.Writes).AcceptedUtc);
    }

    private static void AssertSingleError(PolicyValidationResult result, PolicyErrorCode code)
    {
        var issue = Assert.Single(result.Issues);
        Assert.Equal(code, issue.Code);
        Assert.Equal(IssueSeverity.Error, issue.Severity);
        Assert.Equal("", issue.Path);
    }

    private sealed class FakeSource(PolicySourceData data) : IPolicySource
    {
        public CancellationToken LastToken { get; private set; }

        public Task<PolicySourceData> ReadAsync(CancellationToken ct)
        {
            LastToken = ct;
            return Task.FromResult(data);
        }
    }

    private sealed class FakeRevisionStore(AcceptedRevision? stored) : IAcceptedRevisionStore
    {
        public List<AcceptedRevision> Writes { get; } = [];

        public AcceptedRevision? Read() => Writes.Count > 0 ? Writes[^1] : stored;

        public void Write(AcceptedRevision revision) => Writes.Add(revision);
    }
}
