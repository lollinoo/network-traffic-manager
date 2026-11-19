using System.Buffers.Binary;
using System.Text;

namespace Ntm.Contracts.Tests;

public class FrameCodecTests
{
    private const int Max = IpcProtocol.MaxRequestBytes;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static byte[] Header(int length)
    {
        var header = new byte[IpcFrameCodec.HeaderSize];
        BinaryPrimitives.WriteInt32LittleEndian(header, length);
        return header;
    }

    private static byte[] Frame(byte[] payload) => [.. Header(payload.Length), .. payload];

    private static async Task<IpcFrameError> ReadFailureAsync(Stream stream, int max = Max)
    {
        var ex = await Assert.ThrowsAsync<IpcFrameException>(
            async () => await IpcFrameCodec.ReadFrameAsync(stream, max, Ct));
        return ex.Error;
    }

    [Fact]
    public async Task FrameCodec_RoundTrip_ReturnsSamePayload()
    {
        var payload = Encoding.UTF8.GetBytes("""{"version":1,"requestId":"a-1","operation":"GetStatus"}""");
        using var stream = new MemoryStream();

        await IpcFrameCodec.WriteFrameAsync(stream, payload, Max, Ct);
        stream.Position = 0;
        var read = await IpcFrameCodec.ReadFrameAsync(stream, Max, Ct);

        Assert.Equal(payload, read);
    }

    [Fact]
    public async Task Write_ValidPayload_WritesLittleEndianLengthThenPayload()
    {
        byte[] payload = [0x7B, 0x7D, 0x20];
        using var stream = new MemoryStream();

        await IpcFrameCodec.WriteFrameAsync(stream, payload, Max, Ct);

        Assert.Equal(new byte[] { 3, 0, 0, 0, 0x7B, 0x7D, 0x20 }, stream.ToArray());
    }

    [Fact]
    public async Task Write_ValidPayload_WritesOneBufferThenFlushes()
    {
        using var stream = new RecordingStream();

        await IpcFrameCodec.WriteFrameAsync(stream, new byte[] { 1, 2, 3 }, Max, Ct);

        Assert.Equal(1, stream.WriteCalls);
        Assert.Equal(1, stream.FlushCalls);
        Assert.Equal(IpcFrameCodec.HeaderSize + 3, stream.Length);
    }

    [Fact]
    public async Task Write_ExactlyMax_Succeeds()
    {
        using var stream = new MemoryStream();

        await IpcFrameCodec.WriteFrameAsync(stream, new byte[Max], Max, Ct);

        Assert.Equal(IpcFrameCodec.HeaderSize + Max, stream.Length);
    }

    [Fact]
    public async Task Write_Oversize_ThrowsTooLargeAndWritesNothing()
    {
        using var stream = new MemoryStream();

        var ex = await Assert.ThrowsAsync<IpcFrameException>(
            async () => await IpcFrameCodec.WriteFrameAsync(stream, new byte[Max + 1], Max, Ct));

        Assert.Equal(IpcFrameError.TooLarge, ex.Error);
        Assert.Equal(0, stream.Length);
    }

    [Fact]
    public async Task Write_EmptyPayload_ThrowsInvalidLengthAndWritesNothing()
    {
        using var stream = new MemoryStream();

        var ex = await Assert.ThrowsAsync<IpcFrameException>(
            async () => await IpcFrameCodec.WriteFrameAsync(stream, ReadOnlyMemory<byte>.Empty, Max, Ct));

        Assert.Equal(IpcFrameError.InvalidLength, ex.Error);
        Assert.Equal(0, stream.Length);
    }

    [Theory]
    [InlineData(Max + 1)]
    [InlineData(int.MaxValue)]
    public async Task Read_LengthAboveMax_TooLargeWithoutReadingBody(int length)
    {
        // a body shorter than the declared length would turn into Truncated if the codec tried to read it
        using var stream = new MemoryStream([.. Header(length), 1, 2, 3]);

        Assert.Equal(IpcFrameError.TooLarge, await ReadFailureAsync(stream));
        Assert.Equal(IpcFrameCodec.HeaderSize, stream.Position);
    }

    [Fact]
    public async Task Read_ExactlyMax_ReturnsPayload()
    {
        var payload = new byte[Max];
        Array.Fill(payload, (byte)'x');
        using var stream = new MemoryStream(Frame(payload));

        var read = await IpcFrameCodec.ReadFrameAsync(stream, Max, Ct);

        Assert.Equal(payload, read);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(int.MinValue)]
    public async Task Read_ZeroOrNegativeLength_InvalidLength(int length)
    {
        using var stream = new MemoryStream([.. Header(length), 1, 2, 3, 4]);

        Assert.Equal(IpcFrameError.InvalidLength, await ReadFailureAsync(stream));
    }

    [Fact]
    public async Task Read_EofBeforeHeader_ReturnsNull()
    {
        using var stream = new MemoryStream();

        Assert.Null(await IpcFrameCodec.ReadFrameAsync(stream, Max, Ct));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public async Task Read_EofMidHeader_Truncated(int headerBytes)
    {
        using var stream = new MemoryStream(Header(10)[..headerBytes]);

        Assert.Equal(IpcFrameError.Truncated, await ReadFailureAsync(stream));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(4)]
    [InlineData(9)]
    public async Task Read_EofMidPayload_Truncated(int bodyBytes)
    {
        using var stream = new MemoryStream([.. Header(10), .. new byte[bodyBytes]]);

        Assert.Equal(IpcFrameError.Truncated, await ReadFailureAsync(stream));
    }

    [Fact]
    public async Task Read_BackToBackFrames_ReadsEachThenNullAtEof()
    {
        byte[] first = [1, 2, 3];
        byte[] second = [4, 5];
        using var stream = new MemoryStream([.. Frame(first), .. Frame(second)]);

        Assert.Equal(first, await IpcFrameCodec.ReadFrameAsync(stream, Max, Ct));
        Assert.Equal(second, await IpcFrameCodec.ReadFrameAsync(stream, Max, Ct));
        Assert.Null(await IpcFrameCodec.ReadFrameAsync(stream, Max, Ct));
    }

    [Fact(Timeout = 10_000)]
    public async Task Read_StalledStream_HonoursCancellation()
    {
        using var stream = new StalledStream();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        cts.CancelAfter(TimeSpan.FromMilliseconds(50));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => await IpcFrameCodec.ReadFrameAsync(stream, Max, cts.Token));
    }

    // never produces a byte until the token is cancelled
    private sealed class StalledStream : MemoryStream
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return 0;
        }
    }

    private sealed class RecordingStream : MemoryStream
    {
        public int WriteCalls { get; private set; }

        public int FlushCalls { get; private set; }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            WriteCalls++;
            return base.WriteAsync(buffer, cancellationToken);
        }

        public override Task FlushAsync(CancellationToken cancellationToken)
        {
            FlushCalls++;
            return base.FlushAsync(cancellationToken);
        }
    }
}
