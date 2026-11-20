using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Ntm.Core.Inventory;
using Ntm.Core.Serialization;

namespace Ntm.Cli;

// stdout carries JSON only; errors also go to stderr as {"ok":false,"code":"...","message":"..."} (ARCHITECTURE 5.4).
internal static class CliOutput
{
    // For the real stdout/stderr writers and for files: UTF-8 without a byte order mark.
    public static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public static void WriteJson<T>(TextWriter writer, T value, JsonTypeInfo<T> typeInfo)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(typeInfo);
        writer.WriteLine(JsonSerializer.Serialize(value, typeInfo));
    }

    public static void WriteSnapshot(TextWriter writer, NetworkSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteLine(CoreJson.SerializeSnapshot(snapshot));
    }

    public static void WriteDiff(TextWriter writer, SnapshotDiff diff)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteLine(CoreJson.SerializeDiff(diff));
    }

    // Returns exitCode so a command can end with "return CliOutput.WriteError(...)".
    public static int WriteError(TextWriter stderr, string code, string message, int exitCode)
    {
        WriteJson(stderr, new CliError(false, code, message), CliJsonContext.Default.CliError);
        return exitCode;
    }
}
