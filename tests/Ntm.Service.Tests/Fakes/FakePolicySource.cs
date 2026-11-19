using Ntm.Core.Policy;
using Ntm.Core.Ports;

namespace Ntm.Service.Tests.Fakes;

// Feeds the real Core PolicyLoader. Starts as NotFound (no policy file); Set(...) changes what the next read returns.
public sealed class FakePolicySource : IPolicySource
{
    private PolicySourceData _data = new(PolicySourceStatus.NotFound, ReadOnlyMemory<byte>.Empty, SignatureStatus.NotPresent);
    private int _readCount;

    public int ReadCount => Volatile.Read(ref _readCount);

    public PolicySourceData Data
    {
        get => Volatile.Read(ref _data);
        set => Volatile.Write(ref _data, value);
    }

    // The file exists, is trusted and holds these bytes (PolicyJsonBuilder).
    public void Set(byte[] json, SignatureStatus signature = SignatureStatus.NotPresent)
        => Data = new PolicySourceData(PolicySourceStatus.Ok, json, signature);

    // A failed read (NotFound, TooLarge, Untrusted, ReadError) with no content.
    public void Set(PolicySourceStatus status)
        => Data = new PolicySourceData(status, ReadOnlyMemory<byte>.Empty, SignatureStatus.NotPresent);

    public Task<PolicySourceData> ReadAsync(CancellationToken ct)
    {
        if (ct.IsCancellationRequested)
        {
            return Task.FromCanceled<PolicySourceData>(ct);
        }

        Interlocked.Increment(ref _readCount);
        return Task.FromResult(Data);
    }
}
