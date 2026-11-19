using Ntm.Core.Browser;
using Ntm.Core.Ports;

namespace Ntm.Cli.Commands;

// ntm edge: the Edge proxy-policy report for HKLM and HKCU (FR-12, D19). The user-scope report exists only here, because the service
// runs as SYSTEM and its HKCU is not the signed-in user's. Read-only; findings are data, so the exit code is 0 unless the read fails.
internal sealed class EdgeCommand(IEdgePolicyReader reader, TextWriter stdout, TextWriter stderr)
{
    public const string ReadFailedCode = "EDGE_READ_FAILED";

    public int Run()
    {
        EdgeReport report;
        try
        {
            report = new EdgeReport(reader.Read(PolicyHive.Machine), reader.Read(PolicyHive.User));
        }
        catch (Exception ex)
        {
            return CliOutput.WriteError(stderr, ReadFailedCode, $"Reading the Edge policy failed ({ex.GetType().Name}).", ExitCodes.Internal);
        }

        CliOutput.WriteJson(stdout, report, CliJsonContext.Default.EdgeReport);
        return ExitCodes.Ok;
    }
}
