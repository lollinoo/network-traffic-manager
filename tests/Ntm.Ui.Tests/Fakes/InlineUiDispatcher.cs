using Ntm.Ui.Infrastructure;

namespace Ntm.Ui.Tests.Fakes;

// runs every posted action immediately on the calling thread, so view models are testable without a WPF dispatcher
internal sealed class InlineUiDispatcher : IUiDispatcher
{
    public int PostCount { get; private set; }

    public void Post(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);
        PostCount++;
        action();
    }
}
