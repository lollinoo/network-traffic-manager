using Microsoft.Extensions.Time.Testing;
using Ntm.Core.Policy;
using Ntm.Windows.Policy;
using Ntm.Windows.Security;

namespace Ntm.Windows.IntegrationTests.Policy;

public sealed class FilePolicySourceTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "ntm-fps-" + Guid.NewGuid().ToString("N"));

    public FilePolicySourceTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static string Example(string name) => Path.Combine(AppContext.BaseDirectory, "policies", "examples", name);

    private string CopyExample(string name)
    {
        var target = Path.Combine(_dir, name);
        File.Copy(Example(name), target);
        return target;
    }

    [Theory]
    [Trait("Category", "Integration")]
    [InlineData("diagnostics-only.json")]
    [InlineData("approved-routes-inert.json")]
    public async Task ReadAsync_InertExampleUnprotected_OkAndLoadsAsDiagnosticsOnly(string name)
    {
        var path = Example(name);
        var source = new FilePolicySource(path, SecureFileMode.Unprotected, Path.GetDirectoryName(path)!, TimeProvider.System);

        var data = await source.ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal(PolicySourceStatus.Ok, data.Status);
        Assert.Equal(SignatureStatus.NotPresent, data.Signature);
        Assert.Equal(File.ReadAllBytes(path), data.Content.ToArray());
        var now = DateTimeOffset.UtcNow;
        var result = PolicyLoader.Load(data, null, now);
        Assert.True(result.IsValid);
        Assert.Equal(PolicyMode.DiagnosticsOnly, ModeResolver.Resolve(result, AdminOverrides.Default, now).EffectiveMode);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task ReadAsync_ProtectedTempCopy_Untrusted()
    {
        var path = CopyExample("diagnostics-only.json");
        var source = new FilePolicySource(path, SecureFileMode.Protected, _dir, TimeProvider.System);

        var data = await source.ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal(PolicySourceStatus.Untrusted, data.Status);
        Assert.True(data.Content.IsEmpty);
        Assert.Equal(PolicyErrorCode.PolicySourceUntrusted, Assert.Single(PolicyLoader.Load(data, null, DateTimeOffset.UtcNow).Issues).Code);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task ReadAsync_MissingFile_NotFound()
    {
        var path = Path.Combine(_dir, "missing.json");
        var source = new FilePolicySource(path, SecureFileMode.Unprotected, _dir, TimeProvider.System);

        var data = await source.ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal(PolicySourceStatus.NotFound, data.Status);
        Assert.True(data.Content.IsEmpty);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task ReadAsync_EmptyFile_ReadError()
    {
        var path = Path.Combine(_dir, "empty.json");
        File.WriteAllBytes(path, []);
        var source = new FilePolicySource(path, SecureFileMode.Unprotected, _dir, TimeProvider.System);

        var data = await source.ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal(PolicySourceStatus.ReadError, data.Status);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task ReadAsync_OversizedFile_TooLarge()
    {
        var path = Path.Combine(_dir, "big.json");
        File.WriteAllBytes(path, new byte[256 * 1024 + 1]);
        var source = new FilePolicySource(path, SecureFileMode.Unprotected, _dir, TimeProvider.System);

        var data = await source.ReadAsync(TestContext.Current.CancellationToken);

        Assert.Equal(PolicySourceStatus.TooLarge, data.Status);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task ReadAsync_BusyThenFree_RetriesOnceAfter500MsAndSucceeds()
    {
        var path = CopyExample("diagnostics-only.json");
        var time = new FakeTimeProvider();
        var source = new FilePolicySource(path, SecureFileMode.Unprotected, _dir, time);
        Task<PolicySourceData> pending;
        using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            // The first read runs synchronously up to the retry delay, so it already saw the lock.
            pending = source.ReadAsync(TestContext.Current.CancellationToken);
            Assert.False(pending.IsCompleted);
        }

        time.Advance(TimeSpan.FromMilliseconds(500));
        var data = await pending;

        Assert.Equal(PolicySourceStatus.Ok, data.Status);
        Assert.Equal(File.ReadAllBytes(path), data.Content.ToArray());
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task ReadAsync_BusyTwice_ReadError()
    {
        var path = CopyExample("diagnostics-only.json");
        var time = new FakeTimeProvider();
        var source = new FilePolicySource(path, SecureFileMode.Unprotected, _dir, time);
        using var locked = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        var pending = source.ReadAsync(TestContext.Current.CancellationToken);
        time.Advance(TimeSpan.FromMilliseconds(500));
        var data = await pending;

        Assert.Equal(PolicySourceStatus.ReadError, data.Status);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task ReadAsync_CancelledWhileWaitingToRetry_Throws()
    {
        var path = CopyExample("diagnostics-only.json");
        var source = new FilePolicySource(path, SecureFileMode.Unprotected, _dir, new FakeTimeProvider());
        using var locked = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        using var cts = new CancellationTokenSource();

        var pending = source.ReadAsync(cts.Token);
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
    }
}
