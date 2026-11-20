using Ntm.Ui.Infrastructure;

namespace Ntm.Ui.Tests.Fakes;

internal sealed class FakeReportSaveDialog : IReportSaveDialog
{
    private readonly List<string> _suggestedNames = [];

    // null simulates a cancelled dialog
    public string? PathToReturn { get; set; }

    public IReadOnlyList<string> SuggestedNames => _suggestedNames;

    public int PickCount => _suggestedNames.Count;

    public string? LastSuggestedName => _suggestedNames.Count == 0 ? null : _suggestedNames[^1];

    public string? PickPath(string suggestedFileName)
    {
        _suggestedNames.Add(suggestedFileName);
        return PathToReturn;
    }
}
