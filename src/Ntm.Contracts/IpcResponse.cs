namespace Ntm.Contracts;

// wire: {"version":1,"requestId":"..","ok":true,"data":{..}}  |  {..,"ok":false,"error":{"code":"..."}}
public sealed record IpcResponse<TData>
    where TData : class
{
    public required int Version { get; init; }

    // omitted when the request id could not be validated
    public string? RequestId { get; init; }

    public required bool Ok { get; init; }

    // non-null if and only if Ok
    public TData? Data { get; init; }

    // non-null if and only if !Ok
    public IpcError? Error { get; init; }
}

public sealed record IpcError
{
    public required IpcErrorCode Code { get; init; }

    public int? RetryAfterMs { get; init; }
}

// TData of error-only responses (data is never written)
public sealed record NoData;
