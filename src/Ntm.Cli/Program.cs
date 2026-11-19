using System.Reflection;
using Ntm.Cli;

var stdout = new StreamWriter(Console.OpenStandardOutput(), CliOutput.Utf8NoBom) { AutoFlush = true };
var stderr = new StreamWriter(Console.OpenStandardError(), CliOutput.Utf8NoBom) { AutoFlush = true };
return await CliProgram.RunAsync(args, stdout, stderr).ConfigureAwait(false);

namespace Ntm.Cli
{
    // In-process entry point: Program.cs hands it the real console streams, tests hand it string writers.
    internal static class CliProgram
    {
        public const string InternalErrorCode = "INTERNAL_ERROR";

        private const string HelpText = """
            ntm - Network Traffic Manager diagnostics (read-only)

            Usage:
              ntm snapshot [--out <file>]     capture the network state as JSON
              ntm diff <a.json> <b.json>      compare two snapshots (exit 0 = no changes)
              ntm route <ip>                  show the route Windows uses for <ip>
              ntm validate-policy <file>      validate a policy file and print its effective mode
              ntm probe [--id <id>]...        run the policy's user-context probes
              ntm edge                        show the Microsoft Edge proxy policy
              ntm help | --help | --version

            Exit codes: 0 ok, 1 negative result, 2 usage error, 3 input/IO error, 4 internal error.
            """;

        public static async Task<int> RunAsync(string[] args, TextWriter stdout, TextWriter stderr)
        {
            ArgumentNullException.ThrowIfNull(args);
            ArgumentNullException.ThrowIfNull(stdout);
            ArgumentNullException.ThrowIfNull(stderr);

            try
            {
                var parsed = CliArgs.Parse(args);
                if (!parsed.IsOk)
                {
                    return CliOutput.WriteError(stderr, parsed.ErrorCode, parsed.ErrorMessage, ExitCodes.Usage);
                }

                var cli = parsed.Args;
                switch (cli.Verb)
                {
                    case CliVerb.Help:
                        stdout.WriteLine(HelpText);
                        return ExitCodes.Ok;
                    case CliVerb.Version:
                        stdout.WriteLine(Version());
                        return ExitCodes.Ok;
                    case CliVerb.Snapshot:
                        return await CliComposition.Snapshot(stdout, stderr).RunAsync(cli.OutPath, CancellationToken.None).ConfigureAwait(false);
                    case CliVerb.Diff:
                        return await CliComposition.Diff(stdout, stderr).RunAsync(cli.Positionals[0], cli.Positionals[1], CancellationToken.None).ConfigureAwait(false);
                    case CliVerb.Route:
                        return await CliComposition.Route(stdout, stderr).RunAsync(cli.Positionals[0], CancellationToken.None).ConfigureAwait(false);
                    case CliVerb.ValidatePolicy:
                        return CliComposition.ValidatePolicy(stdout, stderr).Run(cli.Positionals[0]);
                    case CliVerb.Probe:
                        return await CliComposition.Probe(stdout, stderr).RunAsync(cli.ProbeIds, CancellationToken.None).ConfigureAwait(false);
                    case CliVerb.Edge:
                        return CliComposition.Edge(stdout, stderr).Run();
                    default:
                        return CliOutput.WriteError(stderr, InternalErrorCode, "Unhandled verb.", ExitCodes.Internal);
                }
            }
            catch (Exception ex)
            {
                return CliOutput.WriteError(stderr, InternalErrorCode, $"Unexpected error: {ex.GetType().Name}.", ExitCodes.Internal);
            }
        }

        private static string Version()
        {
            var info = typeof(CliProgram).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
            // Drop the "+commit" build metadata the SDK appends.
            return (info ?? "0.0.0").Split('+')[0];
        }
    }
}
