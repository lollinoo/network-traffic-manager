using Ntm.Windows.IntegrationTests.TestSupport;

namespace Ntm.Windows.IntegrationTests.Probes;

// Source scan: strict TLS must not be weakened anywhere in the product (SPEC 13.2).
public class StrictTlsSourceGuardTests
{
    private static readonly string[] Forbidden =
    [
        "ServerCertificateCustomValidationCallback",
        "RemoteCertificateValidationCallback",
        "DangerousAcceptAnyServerCertificateValidator",
        "X509RevocationMode.NoCheck",
        "CertificateRevocationCheckMode.NoCheck",
    ];

    private static List<string> ProductSources()
    {
        var sep = Path.DirectorySeparatorChar;
        return Directory.EnumerateFiles(RepoRoot.Combine("src"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{sep}obj{sep}", StringComparison.Ordinal) && !f.Contains($"{sep}bin{sep}", StringComparison.Ordinal))
            .ToList();
    }

    [Fact]
    public void ProductSources_IncludeStrictHandlerFactory()
    {
        Assert.Contains(ProductSources(), f => f.EndsWith("StrictHttpHandlerFactory.cs", StringComparison.Ordinal));
    }

    [Fact]
    public void ProductSources_ContainNoPermissiveTlsApi()
    {
        var offenders = (
            from file in ProductSources()
            let text = File.ReadAllText(file)
            from token in Forbidden
            where text.Contains(token, StringComparison.Ordinal)
            select $"{Path.GetRelativePath(RepoRoot.Path, file)}: {token}").ToList();

        Assert.Empty(offenders);
    }

    [Fact]
    public void SocketsHttpHandler_IsConstructedOnlyInStrictFactory()
    {
        var offenders = ProductSources()
            .Where(f => !f.EndsWith("StrictHttpHandlerFactory.cs", StringComparison.Ordinal))
            .Where(f => File.ReadAllText(f).Contains("new SocketsHttpHandler", StringComparison.Ordinal))
            .Select(f => Path.GetRelativePath(RepoRoot.Path, f))
            .ToList();

        Assert.Empty(offenders);
    }
}
