using System.Buffers.Binary;

namespace Ntm.Contracts;

// 4-byte little-endian Int32 length + UTF-8 JSON payload
public static class IpcFrameCodec
{
    public const int HeaderSize = 4;

    // null = clean EOF before the first header byte
    public static async ValueTask<byte[]?> ReadFrameAsync(Stream stream, int maxPayloadBytes, CancellationToken ct)
    {
        var header = new byte[HeaderSize];
        var got = await stream.ReadAtLeastAsync(header, HeaderSize, throwOnEndOfStream: false, ct).ConfigureAwait(false);
        if (got == 0)
        {
            return null;
        }

        if (got < HeaderSize)
        {
            throw new IpcFrameException(IpcFrameError.Truncated);
        }

        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0)
        {
            throw new IpcFrameException(IpcFrameError.InvalidLength);
        }

        // rejected before the body is allocated or read
        if (length > maxPayloadBytes)
        {
            throw new IpcFrameException(IpcFrameError.TooLarge);
        }

        var payload = new byte[length];
        got = await stream.ReadAtLeastAsync(payload, length, throwOnEndOfStream: false, ct).ConfigureAwait(false);
        if (got < length)
        {
            throw new IpcFrameException(IpcFrameError.Truncated);
        }

        return payload;
    }

    public static async ValueTask WriteFrameAsync(Stream stream, ReadOnlyMemory<byte> payload, int maxPayloadBytes, CancellationToken ct)
    {
        if (payload.IsEmpty)
        {
            throw new IpcFrameException(IpcFrameError.InvalidLength);
        }

        if (payload.Length > maxPayloadBytes)
        {
            throw new IpcFrameException(IpcFrameError.TooLarge);
        }

        // header and payload in one buffer, so a single write cannot tear the header
        var frame = new byte[HeaderSize + payload.Length];
        BinaryPrimitives.WriteInt32LittleEndian(frame, payload.Length);
        payload.CopyTo(frame.AsMemory(HeaderSize));
        await stream.WriteAsync(frame, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }
}
