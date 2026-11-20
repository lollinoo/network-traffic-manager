using Ntm.Core.Policy;
using Ntm.Core.Ports;
using Ntm.Windows.Security;

namespace Ntm.Windows.Policy;

public sealed class FilePolicySource(string path, SecureFileMode mode, string trustedRoot, TimeProvider time) : IPolicySource
{
    private static readonly TimeSpan BusyRetryDelay = TimeSpan.FromMilliseconds(500);

    public async Task<PolicySourceData> ReadAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var result = SecureFileReader.Read(path, mode, trustedRoot);
        if (result.Error == SecureFileError.Busy)
        {
            // A GPP copy of the policy file may still be in progress: retry once.
            await Task.Delay(BusyRetryDelay, time, ct).ConfigureAwait(false);
            result = SecureFileReader.Read(path, mode, trustedRoot);
        }

        var status = result.Error switch
        {
            SecureFileError.None => PolicySourceStatus.Ok,
            SecureFileError.Missing => PolicySourceStatus.NotFound,
            SecureFileError.TooLarge => PolicySourceStatus.TooLarge,
            SecureFileError.Redirected or SecureFileError.InsecureAcl => PolicySourceStatus.Untrusted,
            _ => PolicySourceStatus.ReadError,
        };
        ReadOnlyMemory<byte> content = status == PolicySourceStatus.Ok && result.Content is { } bytes ? bytes : default;
        return new PolicySourceData(status, content, SignatureStatus.NotPresent);
    }
}
