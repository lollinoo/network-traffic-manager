using Ntm.Service.Hosting;

namespace Ntm.Service.Tests.Hosting;

public sealed class DataDirectoryGuardTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "ntm-ddg-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_root))
        {
            Directory.Delete(_root, recursive: true);
        }
    }

    [Fact]
    public void Check_MissingDirectory_IsInsecureWithReason()
    {
        var result = DataDirectoryGuard.Check(Path.Combine(_root, "absent"));

        Assert.False(result.IsOk);
        Assert.False(string.IsNullOrWhiteSpace(result.Reason));
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Check_TempDirectoryWithInheritedUsersWriteAcl_IsInsecure()
    {
        // %TEMP% inherits an ACL that lets non-admin users write.
        Directory.CreateDirectory(_root);

        var result = DataDirectoryGuard.Check(_root);

        Assert.False(result.IsOk);
        Assert.False(string.IsNullOrWhiteSpace(result.Reason));
    }

    [Fact]
    public void Ok_HasNoReason()
    {
        Assert.True(DirectoryCheck.Ok.IsOk);
        Assert.Null(DirectoryCheck.Ok.Reason);
    }

    [Fact]
    public void Insecure_CarriesReason()
    {
        var check = DirectoryCheck.Insecure("why");

        Assert.False(check.IsOk);
        Assert.Equal("why", check.Reason);
    }
}
