using System.Buffers.Binary;
using System.IO.Pipes;
using System.Security.Principal;
using Ntm.Contracts;

namespace Ntm.Ipc.SecurityTests.TestSupport;

// Bypasses NtmPipeClient (and its authenticity check) to put arbitrary bytes on a test pipe:
// raw payloads, oversized/invalid length headers, partial frames and slowloris writes.
internal sealed class RawPipeClient : IAsyncDisposable
{
    private readonly NamedPipeClientStream _pipe;

    private RawPipeClient(NamedPipeClientStream pipe)
    {
        _pipe = pipe;
    }

    public Stream Stream => _pipe;

    public static async Task<RawPipeClient> ConnectAsync(string pipeName, TimeSpan timeout)
    {
        var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        try
        {
            await pipe.ConnectAsync((int)timeout.TotalMilliseconds).ConfigureAwait(false);
        }
        catch
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        return new RawPipeClient(pipe);
    }

    // arbitrary bytes, no framing
    public async Task SendRawAsync(ReadOnlyMemory<byte> bytes)
    {
        await _pipe.WriteAsync(bytes).ConfigureAwait(false);
        await _pipe.FlushAsync().ConfigureAwait(false);
    }

    // only the 4-byte little-endian length header (zero, negative, oversized, ...)
    public Task SendLengthHeaderAsync(int length)
    {
        var header = new byte[IpcFrameCodec.HeaderSize];
        BinaryPrimitives.WriteInt32LittleEndian(header, length);
        return SendRawAsync(header);
    }

    // a well-formed frame around an arbitrary payload
    public async Task SendFrameAsync(ReadOnlyMemory<byte> payload) =>
        await IpcFrameCodec.WriteFrameAsync(_pipe, payload, int.MaxValue, CancellationToken.None).ConfigureAwait(false);

    public Task SendRequestAsync(IpcRequest request) =>
        SendFrameAsync(IpcJson.SerializeRequest(request));

    // slowloris: a few bytes at a time with a real pause between writes
    public async Task SendSlowlyAsync(ReadOnlyMemory<byte> bytes, int chunkSize, TimeSpan pause)
    {
        for (var offset = 0; offset < bytes.Length; offset += chunkSize)
        {
            await SendRawAsync(bytes.Slice(offset, Math.Min(chunkSize, bytes.Length - offset))).ConfigureAwait(false);
            await Task.Delay(pause).ConfigureAwait(false);
        }
    }

    // one response frame payload; null = the server closed the pipe without answering
    public async Task<byte[]?> ReadFrameAsync(TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        try
        {
            return await IpcFrameCodec.ReadFrameAsync(_pipe, IpcProtocol.MaxResponseBytes, cts.Token).ConfigureAwait(false);
        }
        catch (IOException)
        {
            return null;
        }
    }

    public async Task<IpcResponse<TData>> ReadResponseAsync<TData>(TimeSpan timeout)
        where TData : class
    {
        var payload = await ReadFrameAsync(timeout).ConfigureAwait(false)
            ?? throw new EndOfStreamException("Server closed the pipe without a response.");
        return IpcJson.DeserializeResponse<TData>(payload);
    }

    // send one request and read one response
    public async Task<IpcResponse<TData>> SendAsync<TData>(IpcRequest request, TimeSpan timeout)
        where TData : class
    {
        await SendRequestAsync(request).ConfigureAwait(false);
        return await ReadResponseAsync<TData>(timeout).ConfigureAwait(false);
    }

    // true when the server closes its end (EOF or broken pipe) within the timeout; any unread response is discarded
    public async Task<bool> WaitForServerCloseAsync(TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        var buffer = new byte[256];
        try
        {
            while (await _pipe.ReadAsync(buffer, cts.Token).ConfigureAwait(false) > 0)
            {
            }

            return true;
        }
        catch (IOException)
        {
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }

    public ValueTask DisposeAsync() => _pipe.DisposeAsync();
}
