using Ntm.Windows.IntegrationTests.TestSupport;
using Ntm.Windows.Security;

namespace Ntm.Windows.IntegrationTests.Security;

[Trait("Category", "Integration")]
public sealed class SecureFileReaderTests
{
    private const int DefaultMax = 256 * 1024;

    [Theory]
    [InlineData(SecureFileMode.Protected)]
    [InlineData(SecureFileMode.Unprotected)]
    public void Read_MissingFile_ReturnsMissing(SecureFileMode mode)
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.FullPath, "policy.json");

        var result = SecureFileReader.Read(path, mode, dir.FullPath);

        Assert.Equal(SecureFileError.Missing, result.Error);
        Assert.Null(result.Content);
    }

    [Fact]
    public void Read_MissingParentDirectory_ReturnsMissing()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.FullPath, "nope", "policy.json");

        var result = SecureFileReader.Read(path, SecureFileMode.Unprotected, dir.FullPath);

        Assert.Equal(SecureFileError.Missing, result.Error);
    }

    [Fact]
    public void Read_EmptyFile_ReturnsEmpty()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.FullPath, "policy.json");
        File.WriteAllBytes(path, []);

        var result = SecureFileReader.Read(path, SecureFileMode.Unprotected, dir.FullPath);

        Assert.Equal(SecureFileError.Empty, result.Error);
        Assert.Null(result.Content);
    }

    [Fact]
    public void Read_FileOverCap_ReturnsTooLarge()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.FullPath, "policy.json");
        File.WriteAllBytes(path, new byte[300 * 1024]);

        var result = SecureFileReader.Read(path, SecureFileMode.Unprotected, dir.FullPath);

        Assert.Equal(SecureFileError.TooLarge, result.Error);
        Assert.Null(result.Content);
    }

    [Fact]
    public void Read_FileExactlyAtCap_ReturnsContent()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.FullPath, "policy.json");
        var bytes = new byte[DefaultMax];
        Array.Fill(bytes, (byte)'x');
        File.WriteAllBytes(path, bytes);

        var result = SecureFileReader.Read(path, SecureFileMode.Unprotected, dir.FullPath);

        Assert.Equal(SecureFileError.None, result.Error);
        Assert.Equal(bytes, result.Content);
    }

    [Fact]
    public void Read_CustomMaxBytes_IsHonoured()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.FullPath, "policy.json");
        File.WriteAllBytes(path, new byte[11]);

        var result = SecureFileReader.Read(path, SecureFileMode.Unprotected, dir.FullPath, maxBytes: 10);

        Assert.Equal(SecureFileError.TooLarge, result.Error);
    }

    [Fact]
    public void Read_UnprotectedMode_ReturnsExactBytes()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.FullPath, "policy.json");
        byte[] bytes = [0xEF, 0xBB, 0xBF, (byte)'{', 0, 1, 2, 255, (byte)'}'];
        File.WriteAllBytes(path, bytes);

        var result = SecureFileReader.Read(path, SecureFileMode.Unprotected, dir.FullPath);

        Assert.Equal(SecureFileError.None, result.Error);
        Assert.Equal(bytes, result.Content);
    }

    [Fact]
    public void Read_UnprotectedMode_IgnoresTrustedRootAndAcl()
    {
        using var dir = new TempDirectory();
        using var other = new TempDirectory();
        var path = Path.Combine(dir.FullPath, "policy.json");
        File.WriteAllText(path, "{}");

        var result = SecureFileReader.Read(path, SecureFileMode.Unprotected, other.FullPath);

        Assert.Equal(SecureFileError.None, result.Error);
    }

    [Fact]
    public void Read_FileHeldOpenForWrite_ReturnsBusy()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.FullPath, "policy.json");
        File.WriteAllText(path, "{}");
        using var writer = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite);

        var result = SecureFileReader.Read(path, SecureFileMode.Unprotected, dir.FullPath);

        Assert.Equal(SecureFileError.Busy, result.Error);
        Assert.Null(result.Content);
    }

    [Fact]
    public void Read_ProtectedModeTempFile_ReturnsInsecureAcl()
    {
        // A file created in %TEMP% is owned by the current user (not a policy writer) and inherits user write ACEs.
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.FullPath, "policy.json");
        File.WriteAllText(path, "{}");

        var result = SecureFileReader.Read(path, SecureFileMode.Protected, dir.FullPath);

        Assert.Equal(SecureFileError.InsecureAcl, result.Error);
        Assert.Null(result.Content);
    }

    [Fact]
    public void Read_ProtectedModePathOutsideTrustedRoot_ReturnsRedirected()
    {
        using var dir = new TempDirectory();
        using var other = new TempDirectory();
        var path = Path.Combine(dir.FullPath, "policy.json");
        File.WriteAllText(path, "{}");

        var result = SecureFileReader.Read(path, SecureFileMode.Protected, other.FullPath);

        Assert.Equal(SecureFileError.Redirected, result.Error);
    }

    [Fact]
    public void Read_ProtectedModeSiblingWithRootPrefix_ReturnsRedirected()
    {
        using var dir = new TempDirectory();
        var root = Path.Combine(dir.FullPath, "root");
        var sibling = Path.Combine(dir.FullPath, "root-evil");
        Directory.CreateDirectory(root);
        Directory.CreateDirectory(sibling);
        var path = Path.Combine(sibling, "policy.json");
        File.WriteAllText(path, "{}");

        var result = SecureFileReader.Read(path, SecureFileMode.Protected, root);

        Assert.Equal(SecureFileError.Redirected, result.Error);
    }

    [Theory]
    [InlineData(@"policy.json")]
    [InlineData(@"..\policy.json")]
    public void Read_ProtectedModeRelativePath_ReturnsUnreadable(string relative)
    {
        using var dir = new TempDirectory();

        var result = SecureFileReader.Read(relative, SecureFileMode.Protected, dir.FullPath);

        Assert.Equal(SecureFileError.Unreadable, result.Error);
    }

    [Fact]
    public void Read_ProtectedModeNonNormalizedPath_ReturnsUnreadable()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.FullPath, "sub", "..", "policy.json");

        var result = SecureFileReader.Read(path, SecureFileMode.Protected, dir.FullPath);

        Assert.Equal(SecureFileError.Unreadable, result.Error);
    }

    [Fact]
    public void Read_ProtectedModeFileSymlink_ReturnsRedirected()
    {
        using var dir = new TempDirectory();
        var target = Path.Combine(dir.FullPath, "target.json");
        var link = Path.Combine(dir.FullPath, "policy.json");
        File.WriteAllText(target, "{}");
        if (!TryCreateFileSymlink(link, target))
        {
            return; // symlink privilege missing on this machine
        }

        var result = SecureFileReader.Read(link, SecureFileMode.Protected, dir.FullPath);

        Assert.Equal(SecureFileError.Redirected, result.Error);
        Assert.Null(result.Content);
    }

    [Fact]
    public void Read_ProtectedModeDirectorySymlinkAncestor_ReturnsRedirected()
    {
        using var dir = new TempDirectory();
        var realDir = Path.Combine(dir.FullPath, "real");
        var linkDir = Path.Combine(dir.FullPath, "linked");
        Directory.CreateDirectory(realDir);
        File.WriteAllText(Path.Combine(realDir, "policy.json"), "{}");
        if (!TryCreateDirectorySymlink(linkDir, realDir))
        {
            return; // symlink privilege missing on this machine
        }

        var result = SecureFileReader.Read(Path.Combine(linkDir, "policy.json"), SecureFileMode.Protected, dir.FullPath);

        Assert.Equal(SecureFileError.Redirected, result.Error);
    }

    private static bool TryCreateFileSymlink(string link, string target)
    {
        try
        {
            File.CreateSymbolicLink(link, target);
            return true;
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static bool TryCreateDirectorySymlink(string link, string target)
    {
        try
        {
            Directory.CreateSymbolicLink(link, target);
            return true;
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }
}
