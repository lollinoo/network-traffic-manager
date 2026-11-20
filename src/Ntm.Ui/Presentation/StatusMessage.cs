namespace Ntm.Ui.Presentation;

public enum MessageSeverity
{
    Info,
    Warning,
    Error,
}

// Text is Italian and already carries the severity prefix, so meaning never depends on colour.
public sealed record StatusMessage(string Code, MessageSeverity Severity, string Text);
