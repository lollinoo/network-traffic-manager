using Ntm.Core.Codes;
using Ntm.Core.Policy;
using Ntm.Windows.Security;

namespace Ntm.Cli.Commands;

// "ntm validate-policy <file>": strict validation plus the effective mode. The file is read Unprotected (D7): the CLI can never write routes.
internal sealed class ValidatePolicyCommand(TimeProvider time, TextWriter stdout, TextWriter stderr)
{
    public int Run(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return CliOutput.WriteError(stderr, "PATH_INVALID", "The policy path is not valid.", ExitCodes.InputError);
        }

        string fullPath;
        string directory;
        try
        {
            fullPath = Path.GetFullPath(path);
            directory = Path.GetDirectoryName(fullPath) ?? fullPath;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return CliOutput.WriteError(stderr, "PATH_INVALID", "The policy path is not valid.", ExitCodes.InputError);
        }

        var read = SecureFileReader.Read(fullPath, SecureFileMode.Unprotected, directory);
        if (read.Error != SecureFileError.None || read.Content is null)
        {
            var code = WireName.Of(read.Error == SecureFileError.None ? SecureFileError.Unreadable : read.Error);
            return CliOutput.WriteError(stderr, code, $"The policy file could not be read ({code}).", ExitCodes.InputError);
        }

        var now = time.GetUtcNow();
        var data = new PolicySourceData(PolicySourceStatus.Ok, read.Content, SignatureStatus.NotPresent);
        var result = PolicyLoader.Load(data, null, now);
        var decision = ModeResolver.Resolve(result, AdminOverrides.Default, now);

        var issues = result.Issues.Select(i => new PolicyIssueLine(WireName.Of(i.Code), i.Severity, i.Path)).ToList();
        var report = new ValidatePolicyReport(
            result.IsValid, result.Policy?.PolicyId, result.Policy?.Revision, decision.EffectiveMode, result.Policy?.KillSwitch ?? false, issues);
        CliOutput.WriteJson(stdout, report, CliJsonContext.Default.ValidatePolicyReport);
        return result.IsValid ? ExitCodes.Ok : ExitCodes.Negative;
    }
}
