namespace Ntm.Cli;

// Process exit codes of the ntm CLI (ARCHITECTURE 5.4).
internal static class ExitCodes
{
    // Success: snapshot complete, diff empty, route found, policy valid, all probes OK.
    public const int Ok = 0;

    // Negative domain result: incomplete snapshot, non-empty diff, no route, invalid policy, probe not OK.
    public const int Negative = 1;

    // Usage error: unknown verb or option, missing or extra positionals.
    public const int Usage = 2;

    // Input or I/O error: file missing, unreadable, too big or unparseable.
    public const int InputError = 3;

    // Unexpected internal error.
    public const int Internal = 4;
}
