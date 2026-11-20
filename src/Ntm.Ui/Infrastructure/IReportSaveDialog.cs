namespace Ntm.Ui.Infrastructure;

public interface IReportSaveDialog
{
    // Returns the chosen path, or null when the user cancelled.
    string? PickPath(string suggestedFileName);
}
