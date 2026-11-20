using System.Globalization;

namespace Ntm.Windows.Interop;

// Win32 / NETIO_STATUS codes the IP Helper read and write adapters branch on.
internal static class Win32Error
{
    internal const int Success = 0;
    internal const int FileNotFound = 2;
    internal const int AccessDenied = 5;
    internal const int InvalidHandle = 6;
    internal const int NotEnoughMemory = 8;
    internal const int NotSupported = 50;
    internal const int InvalidParameter = 87;
    internal const int BufferOverflow = 111;
    internal const int NoData = 232;
    internal const int NotFound = 1168;
    internal const int AddressNotAssociated = 1228;
    internal const int NetworkUnreachable = 1231;
    internal const int ObjectAlreadyExists = 5010;

    // "ERROR_NOT_FOUND (1168)" for known codes, "WIN32_ERROR_<code> (<code>)" otherwise; never throws.
    internal static string Describe(int code)
    {
        string name = code switch
        {
            Success => "ERROR_SUCCESS",
            FileNotFound => "ERROR_FILE_NOT_FOUND",
            AccessDenied => "ERROR_ACCESS_DENIED",
            InvalidHandle => "ERROR_INVALID_HANDLE",
            NotEnoughMemory => "ERROR_NOT_ENOUGH_MEMORY",
            NotSupported => "ERROR_NOT_SUPPORTED",
            InvalidParameter => "ERROR_INVALID_PARAMETER",
            BufferOverflow => "ERROR_BUFFER_OVERFLOW",
            NoData => "ERROR_NO_DATA",
            NotFound => "ERROR_NOT_FOUND",
            AddressNotAssociated => "ERROR_ADDRESS_NOT_ASSOCIATED",
            NetworkUnreachable => "ERROR_NETWORK_UNREACHABLE",
            ObjectAlreadyExists => "ERROR_OBJECT_ALREADY_EXISTS",
            _ => string.Create(CultureInfo.InvariantCulture, $"WIN32_ERROR_{code}"),
        };
        return string.Create(CultureInfo.InvariantCulture, $"{name} ({code})");
    }
}
