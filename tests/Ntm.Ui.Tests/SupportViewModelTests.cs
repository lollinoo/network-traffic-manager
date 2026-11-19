using System.Globalization;
using Microsoft.Extensions.Time.Testing;
using Ntm.Contracts;
using Ntm.Ui.Ipc;
using Ntm.Ui.Presentation;
using Ntm.Ui.Tests.Fakes;
using Ntm.Ui.ViewModels;

namespace Ntm.Ui.Tests;

public sealed class SupportViewModelTests : IDisposable
{
    private readonly string _dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "ntm-ui-" + Guid.NewGuid().ToString("N"))).FullName;
    private readonly FakeServiceClient _client = new();
    private readonly FakeReportSaveDialog _dialog = new();
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 11, 19, 20, 15, 30, TimeSpan.Zero));

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private SupportViewModel Create() => new(_client, _dialog, _time, "1.2.3");

    [Fact]
    public void Constructor_UiVersion_IsExposed()
    {
        Assert.Equal("1.2.3", Create().UiVersion);
    }

    [Fact]
    public void ProtocolVersionText_Always_IsContractVersion()
    {
        Assert.Equal(IpcProtocol.Version.ToString(CultureInfo.InvariantCulture), Create().ProtocolVersionText);
    }

    [Fact]
    public void HelpDeskText_Always_IsNotEmpty()
    {
        Assert.False(string.IsNullOrWhiteSpace(Create().HelpDeskText));
    }

    [Fact]
    public void Apply_StatusWithAgentVersion_ShowsAgentVersion()
    {
        var vm = Create();

        vm.Apply(TestData.Status());

        Assert.Equal(TestData.AgentVersion, vm.ServiceVersionText);
    }

    [Fact]
    public void Apply_NullStatus_ClearsStaleServiceVersion()
    {
        var vm = Create();
        vm.Apply(TestData.Status());

        vm.Apply(null);

        Assert.NotEqual(TestData.AgentVersion, vm.ServiceVersionText);
        Assert.False(string.IsNullOrWhiteSpace(vm.ServiceVersionText));
    }

    [Fact]
    public void Apply_StatusWithoutAgentVersion_ShowsPlaceholder()
    {
        var vm = Create();
        vm.Apply(TestData.Status());

        vm.Apply(TestData.Status() with { AgentVersion = null });

        Assert.NotEqual(TestData.AgentVersion, vm.ServiceVersionText);
        Assert.False(string.IsNullOrWhiteSpace(vm.ServiceVersionText));
    }

    [Fact]
    public async Task Export_DialogCancelled_CallsNoServiceOperationAndCreatesNoFile()
    {
        _dialog.PathToReturn = null;
        var vm = Create();

        await vm.ExportCommand.ExecuteAsync(null);

        Assert.Equal(1, _dialog.PickCount);
        Assert.Empty(_client.Calls);
        Assert.Null(vm.ExportResult);
        Assert.Empty(Directory.GetFileSystemEntries(_dir));
    }

    [Fact]
    public async Task Export_Always_SuggestsTimestampedFileName()
    {
        _dialog.PathToReturn = null;

        await Create().ExportCommand.ExecuteAsync(null);

        Assert.Equal("ntm-report-20261119-201530.json", _dialog.LastSuggestedName);
    }

    [Fact]
    public async Task Export_PathPicked_WritesExactSerializedReportWithoutBom()
    {
        var path = Path.Combine(_dir, "report.json");
        _dialog.PathToReturn = path;
        var vm = Create();

        await vm.ExportCommand.ExecuteAsync(null);

        Assert.Equal(["ExportDiagnosticReport"], _client.Calls);
        Assert.Equal(IpcJson.SerializeReport(_client.Report), await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken));
        Assert.Equal([path], Directory.GetFileSystemEntries(_dir));
        Assert.Equal("EXPORT_DONE", vm.ExportResult?.Code);
        Assert.Equal(MessageSeverity.Info, vm.ExportResult?.Severity);
    }

    [Fact]
    public async Task Export_ServiceError_ShowsMappedMessageAndCreatesNoFile()
    {
        _dialog.PathToReturn = Path.Combine(_dir, "report.json");
        _client.ExportException = new NtmServiceException(NtmClientFailure.NotRunning);
        var vm = Create();

        await vm.ExportCommand.ExecuteAsync(null);

        Assert.Equal("CLIENT_NOT_RUNNING", vm.ExportResult?.Code);
        Assert.Equal(MessageSeverity.Error, vm.ExportResult?.Severity);
        Assert.Empty(Directory.GetFileSystemEntries(_dir));
    }

    [Fact]
    public async Task Export_TargetDirectoryMissing_ShowsExportFailed()
    {
        _dialog.PathToReturn = Path.Combine(_dir, "missing", "report.json");
        var vm = Create();

        await vm.ExportCommand.ExecuteAsync(null);

        Assert.Equal("EXPORT_FAILED", vm.ExportResult?.Code);
        Assert.Equal(MessageSeverity.Error, vm.ExportResult?.Severity);
    }

    [Fact]
    public async Task Export_SuccessAfterError_ReplacesPreviousMessage()
    {
        _dialog.PathToReturn = Path.Combine(_dir, "report.json");
        _client.ExportException = new NtmServiceException(NtmClientFailure.Timeout);
        var vm = Create();
        await vm.ExportCommand.ExecuteAsync(null);

        _client.ExportException = null;
        await vm.ExportCommand.ExecuteAsync(null);

        Assert.Equal("EXPORT_DONE", vm.ExportResult?.Code);
    }
}
