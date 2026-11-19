using System.Diagnostics.CodeAnalysis;
using System.Text.Json;

namespace Ntm.Core.Execution;

public static class JournalCodec
{
    // One JSON line, no newline (the writer escapes line breaks inside strings).
    public static string Encode(JournalRecord record)
        => JsonSerializer.Serialize(record, JournalJsonContext.Strict.JournalRecord);

    // Never throws: any malformed, unknown, duplicate, missing or non-canonical content is just false.
    public static bool TryDecode(string line, [NotNullWhen(true)] out JournalRecord? record)
    {
        record = null;
        if (string.IsNullOrWhiteSpace(line))
        {
            return false;
        }

        try
        {
            record = JsonSerializer.Deserialize(line, JournalJsonContext.Strict.JournalRecord);
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException)
        {
            // ArgumentException: a raw unpaired UTF-16 surrogate cannot be transcoded to UTF-8.
            return false;
        }

        return record is not null;
    }
}
