using System.Globalization;
using System.Text;
using Ntm.Contracts.Dto;
using Ntm.Ui.Infrastructure;
using Ntm.Ui.Ipc;
using Ntm.Ui.Presentation;
using Ntm.Ui.Resources;
using Ntm.Ui.Tests.Fakes;
using Ntm.Ui.ViewModels;

namespace Ntm.Ui.Tests;

public class InterfacesViewModelTests
{
    private static readonly CompositeFormat CapturedAtFormat = CompositeFormat.Parse(Strings.Interfaces_CapturedAtFormat);

    private readonly FakeServiceClient _client = new();
    private readonly InterfacesViewModel _viewModel;

    public InterfacesViewModelTests()
    {
        _viewModel = new InterfacesViewModel(_client, new InlineUiDispatcher());
    }

    [Fact]
    public void New_BeforeLoad_IsEmptyWithoutIpc()
    {
        Assert.Empty(_viewModel.Items);
        Assert.Null(_viewModel.CapturedAtText);
        Assert.Null(_viewModel.Error);
        Assert.Equal(0, _client.GetSnapshotSummaryCalls);
    }

    [Fact]
    public async Task LoadCommand_Success_MapsRowsFromServiceStringsVerbatim()
    {
        await _viewModel.LoadCommand.ExecuteAsync(null);

        Assert.Equal(1, _client.GetSnapshotSummaryCalls);
        Assert.Equal(
            [
                new InterfaceRow("Ethernet", "Ethernet", Strings.Interfaces_StatusUp, "10.20.x.x/24", "10.20.x.x"),
                new InterfaceRow("Wi-Fi", "Wi-Fi", Strings.Interfaces_StatusDown, string.Empty, string.Empty),
                new InterfaceRow("Corporate VPN", "Tunnel", Strings.Interfaces_StatusUp, "172.16.x.x/32", string.Empty),
            ],
            _viewModel.Items);
        Assert.Null(_viewModel.Error);
    }

    [Fact]
    public async Task LoadCommand_MultipleValues_JoinedWithCommaAndNeverUnmasked()
    {
        _client.Snapshot = TestData.Snapshot() with
        {
            Interfaces =
            [
                new InterfaceSummaryDto
                {
                    DisplayName = "Ethernet 2",
                    Kind = InterfaceKind.Other,
                    IsUp = true,
                    Addresses = ["10.20.x.x/24", "fe80::x"],
                    Gateways = ["10.20.x.x", "10.21.x.x"],
                },
            ],
        };

        await _viewModel.LoadCommand.ExecuteAsync(null);

        InterfaceRow row = Assert.Single(_viewModel.Items);
        Assert.Equal("10.20.x.x/24, fe80::x", row.Addresses);
        Assert.Equal("10.20.x.x, 10.21.x.x", row.Gateways);
    }

    [Fact]
    public async Task LoadCommand_Success_ShowsCaptureTimeInLocalTime()
    {
        await _viewModel.LoadCommand.ExecuteAsync(null);

        string expectedTime = TestData.Now.ToLocalTime().ToString("HH:mm", CultureInfo.InvariantCulture);
        Assert.Equal(string.Format(CultureInfo.InvariantCulture, CapturedAtFormat, expectedTime), _viewModel.CapturedAtText);
    }

    [Fact]
    public async Task LoadCommand_Twice_ReplacesItemsInsteadOfAppending()
    {
        await _viewModel.LoadCommand.ExecuteAsync(null);
        _client.Snapshot = TestData.Snapshot() with { Interfaces = [TestData.Snapshot().Interfaces[0]] };

        await _viewModel.LoadCommand.ExecuteAsync(null);

        Assert.Single(_viewModel.Items);
        Assert.Equal(2, _client.GetSnapshotSummaryCalls);
    }

    [Fact]
    public async Task LoadCommand_ServiceError_SetsMappedErrorAndLeavesItemsEmpty()
    {
        _client.SnapshotException = new NtmServiceException(NtmClientFailure.NotRunning);

        await _viewModel.LoadCommand.ExecuteAsync(null);

        Assert.Empty(_viewModel.Items);
        Assert.Null(_viewModel.CapturedAtText);
        Assert.NotNull(_viewModel.Error);
        Assert.Equal(ServiceErrorMapper.Map(new NtmServiceException(NtmClientFailure.NotRunning)), _viewModel.Error);
    }

    [Fact]
    public async Task LoadCommand_ErrorAfterSuccess_ClearsStaleRowsAndCaptureTime()
    {
        await _viewModel.LoadCommand.ExecuteAsync(null);
        _client.SnapshotException = new NtmServiceException(NtmClientFailure.Timeout);

        await _viewModel.LoadCommand.ExecuteAsync(null);

        Assert.Empty(_viewModel.Items);
        Assert.Null(_viewModel.CapturedAtText);
        Assert.NotNull(_viewModel.Error);
    }

    [Fact]
    public async Task LoadCommand_SuccessAfterError_ClearsError()
    {
        _client.SnapshotException = new NtmServiceException(NtmClientFailure.NotRunning);
        await _viewModel.LoadCommand.ExecuteAsync(null);
        _client.SnapshotException = null;

        await _viewModel.LoadCommand.ExecuteAsync(null);

        Assert.Null(_viewModel.Error);
        Assert.Equal(3, _viewModel.Items.Count);
    }

    [Fact]
    public async Task LoadCommand_SuccessThenError_ReportsTheLastLoadThroughLastLoadSucceeded()
    {
        Assert.False(_viewModel.LastLoadSucceeded);

        await _viewModel.LoadCommand.ExecuteAsync(null);
        Assert.True(_viewModel.LastLoadSucceeded);

        _client.SnapshotException = new NtmServiceException(NtmClientFailure.NotRunning);
        await _viewModel.LoadCommand.ExecuteAsync(null);
        Assert.False(_viewModel.LastLoadSucceeded);

        _client.SnapshotException = null;
        await _viewModel.LoadCommand.ExecuteAsync(null);
        Assert.True(_viewModel.LastLoadSucceeded);
    }

    [Fact]
    public async Task LoadCommand_ErrorNotYetPostedToTheUi_IsAlreadyReportedAsFailed()
    {
        List<Action> queued = [];
        InterfacesViewModel viewModel = new(_client, new QueueingDispatcher(queued));
        _client.SnapshotException = new NtmServiceException(NtmClientFailure.NotRunning);

        await viewModel.LoadCommand.ExecuteAsync(null);

        Assert.False(viewModel.LastLoadSucceeded);
        Assert.Null(viewModel.Error);
        Assert.Single(queued);
    }

    [Fact]
    public async Task LoadCommand_UnexpectedException_IsMappedNotThrown()
    {
        _client.SnapshotException = new InvalidOperationException("secret detail");

        await _viewModel.LoadCommand.ExecuteAsync(null);

        Assert.NotNull(_viewModel.Error);
        Assert.DoesNotContain("secret detail", _viewModel.Error.Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LoadCommand_WhileLoadInFlight_DoesNotStartSecondCall()
    {
        TaskCompletionSource gate = new(TaskCreationOptions.RunContinuationsAsynchronously);
        _client.SnapshotGate = gate;

        Task first = _viewModel.LoadCommand.ExecuteAsync(null);
        Assert.False(_viewModel.LoadCommand.CanExecute(null));
        Task second = _viewModel.LoadCommand.ExecuteAsync(null);
        gate.SetResult();
        await first;
        await second;

        Assert.Equal(1, _client.GetSnapshotSummaryCalls);
        Assert.True(_viewModel.LoadCommand.CanExecute(null));
    }

    [Fact]
    public void Apply_Snapshot_FillsItemsWithoutIpc()
    {
        _viewModel.Apply(TestData.Snapshot());

        Assert.Equal(3, _viewModel.Items.Count);
        Assert.Equal(0, _client.GetSnapshotSummaryCalls);
    }

    // a dispatcher whose queue has not been pumped: the posted work is only recorded
    private sealed class QueueingDispatcher(List<Action> queued) : IUiDispatcher
    {
        public void Post(Action action) => queued.Add(action);
    }
}
