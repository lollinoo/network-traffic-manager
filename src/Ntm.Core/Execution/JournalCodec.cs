using System.Diagnostics.CodeAnalysis;

namespace Ntm.Core.Execution;

// Stub; implemented by slice C-JNL (M6).
public static class JournalCodec
{
    // One JSON line, no newline.
    public static string Encode(JournalRecord record) => throw new NotImplementedException();

    public static bool TryDecode(string line, [NotNullWhen(true)] out JournalRecord? record) => throw new NotImplementedException();
}
