using System.Diagnostics.CodeAnalysis;

namespace Ntm.Cli;

internal enum CliVerb
{
    Snapshot,
    Diff,
    Route,
    ValidatePolicy,
    Probe,
    Edge,
    Help,
    Version,
}

// Outcome of CliArgs.Parse: either the parsed arguments or a usage error (exit code 2).
internal sealed record CliParseResult
{
    private CliParseResult()
    {
    }

    public CliArgs? Args { get; private init; }

    public string? ErrorCode { get; private init; }

    public string? ErrorMessage { get; private init; }

    [MemberNotNullWhen(true, nameof(Args))]
    [MemberNotNullWhen(false, nameof(ErrorCode), nameof(ErrorMessage))]
    public bool IsOk => Args is not null;

    public static CliParseResult Success(CliArgs args) => new() { Args = args };

    public static CliParseResult Usage(string message) =>
        new() { ErrorCode = CliArgs.UsageErrorCode, ErrorMessage = message };
}

internal sealed record CliArgs(
    CliVerb Verb,
    string? OutPath,
    IReadOnlyList<string> Positionals,
    IReadOnlyList<string> ProbeIds)
{
    public const string UsageErrorCode = "USAGE_ERROR";

    private const string OutOption = "--out";
    private const string IdOption = "--id";

    public static CliParseResult Parse(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);

        if (args.Length == 0)
        {
            return CliParseResult.Usage("missing verb; run 'ntm help'");
        }

        string verbText = args[0];
        (CliVerb Verb, int Positionals, string? Option)? spec = verbText switch
        {
            "snapshot" => (CliVerb.Snapshot, 0, OutOption),
            "diff" => (CliVerb.Diff, 2, null),
            "route" => (CliVerb.Route, 1, null),
            "validate-policy" => (CliVerb.ValidatePolicy, 1, null),
            "probe" => (CliVerb.Probe, 0, IdOption),
            "edge" => (CliVerb.Edge, 0, null),
            "help" or "--help" => (CliVerb.Help, 0, null),
            "--version" => (CliVerb.Version, 0, null),
            _ => null,
        };

        if (spec is not { } verbSpec)
        {
            return CliParseResult.Usage($"unknown verb '{verbText}'; run 'ntm help'");
        }

        string? outPath = null;
        List<string> positionals = [];
        List<string> probeIds = [];

        for (int i = 1; i < args.Length; i++)
        {
            string arg = args[i];

            if (!arg.StartsWith('-'))
            {
                positionals.Add(arg);
                continue;
            }

            if (arg is not (OutOption or IdOption))
            {
                return CliParseResult.Usage($"unknown option '{arg}'");
            }

            if (arg != verbSpec.Option)
            {
                return CliParseResult.Usage($"option '{arg}' is not valid for '{verbText}'");
            }

            if (i + 1 >= args.Length || args[i + 1].Length == 0 || args[i + 1].StartsWith("--", StringComparison.Ordinal))
            {
                return CliParseResult.Usage($"option '{arg}' requires a value");
            }

            string value = args[++i];
            if (arg == IdOption)
            {
                probeIds.Add(value);
            }
            else if (outPath is null)
            {
                outPath = value;
            }
            else
            {
                return CliParseResult.Usage($"option '{arg}' given more than once");
            }
        }

        if (positionals.Count != verbSpec.Positionals)
        {
            return CliParseResult.Usage(
                $"'{verbText}' takes {verbSpec.Positionals} positional argument(s), got {positionals.Count}");
        }

        return CliParseResult.Success(new CliArgs(verbSpec.Verb, outPath, positionals, probeIds));
    }
}
