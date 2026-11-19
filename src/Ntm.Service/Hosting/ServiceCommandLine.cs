namespace Ntm.Service.Hosting;

// DataDir is only meaningful with Console (a service-mode data directory is fixed to ProgramData).
internal sealed record ServiceCommandLine(bool Console, string? DataDir)
{
    // Process exit code for a bad command line (EX_USAGE).
    public const int UsageExitCode = 64;

    // Returns null and a one-line error for unknown, duplicate or incomplete arguments.
    public static ServiceCommandLine? Parse(string[] args, out string? error)
    {
        ArgumentNullException.ThrowIfNull(args);

        var console = false;
        string? dataDir = null;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--console":
                    if (console)
                    {
                        return Fail("Duplicate argument: --console.", out error);
                    }

                    console = true;
                    break;

                case "--data-dir":
                    if (dataDir is not null)
                    {
                        return Fail("Duplicate argument: --data-dir.", out error);
                    }

                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]) || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        return Fail("Argument --data-dir requires a directory.", out error);
                    }

                    try
                    {
                        dataDir = Path.GetFullPath(args[++i]);
                    }
                    catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
                    {
                        return Fail("Argument --data-dir is not a valid path.", out error);
                    }

                    break;

                default:
                    return Fail("Unknown argument.", out error);
            }
        }

        if (dataDir is not null && !console)
        {
            return Fail("Argument --data-dir is only allowed together with --console.", out error);
        }

        error = null;
        return new ServiceCommandLine(console, dataDir);
    }

    private static ServiceCommandLine? Fail(string message, out string? error)
    {
        error = message;
        return null;
    }
}
