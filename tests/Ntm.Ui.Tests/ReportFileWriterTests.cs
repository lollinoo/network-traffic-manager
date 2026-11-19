using System.Text;
using Ntm.Ui.Infrastructure;

namespace Ntm.Ui.Tests;

public sealed class ReportFileWriterTests : IDisposable
{
    private readonly string _dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "ntm-ui-" + Guid.NewGuid().ToString("N"))).FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Fact]
    public async Task WriteAsync_NewFile_WritesUtf8WithoutBom()
    {
        var path = Path.Combine(_dir, "report.json");
        const string content = "{\"nome\":\"caffè\"}";

        await ReportFileWriter.WriteAsync(path, content, CancellationToken.None);

        Assert.Equal(Encoding.UTF8.GetBytes(content), await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task WriteAsync_NewFile_LeavesNoTmpFile()
    {
        var path = Path.Combine(_dir, "report.json");

        await ReportFileWriter.WriteAsync(path, "{}", CancellationToken.None);

        Assert.Equal([path], Directory.GetFiles(_dir));
    }

    [Fact]
    public async Task WriteAsync_ExistingFile_OverwritesIt()
    {
        var path = Path.Combine(_dir, "report.json");
        await File.WriteAllTextAsync(path, "old content that is longer", TestContext.Current.CancellationToken);

        await ReportFileWriter.WriteAsync(path, "new", CancellationToken.None);

        Assert.Equal("new", await File.ReadAllTextAsync(path, TestContext.Current.CancellationToken));
        Assert.Equal([path], Directory.GetFiles(_dir));
    }

    [Fact]
    public async Task WriteAsync_TargetIsDirectory_ThrowsAndRemovesTmp()
    {
        var path = Path.Combine(_dir, "report.json");
        Directory.CreateDirectory(path);

        await Assert.ThrowsAnyAsync<Exception>(() => ReportFileWriter.WriteAsync(path, "{}", CancellationToken.None));

        Assert.False(File.Exists(path + ".tmp"));
        Assert.True(Directory.Exists(path));
    }

    [Fact]
    public async Task WriteAsync_Cancelled_ThrowsAndCreatesNothing()
    {
        var path = Path.Combine(_dir, "report.json");
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ReportFileWriter.WriteAsync(path, "{}", cts.Token));

        Assert.Empty(Directory.GetFiles(_dir));
    }

    [Fact]
    public async Task WriteAsync_MissingDirectory_ThrowsDirectoryNotFound()
    {
        var path = Path.Combine(_dir, "missing", "report.json");

        await Assert.ThrowsAsync<DirectoryNotFoundException>(() => ReportFileWriter.WriteAsync(path, "{}", CancellationToken.None));
    }
}
