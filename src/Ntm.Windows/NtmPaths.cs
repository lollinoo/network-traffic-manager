namespace Ntm.Windows;

// Single source of the product's fixed paths and names (SPEC 14.1).
public sealed record NtmPaths(string Root)
{
    public const string AdminPolicyRegistryKey = @"SOFTWARE\Policies\CompanyX\NetworkTrafficManager";
    public const string ServiceName = "NetworkTrafficManager";

    public static NtmPaths Default { get; } = new(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "CompanyX",
        "NetworkTrafficManager"));

    public string PolicyFile => Path.Combine(Root, "policy.json");

    public string StateDirectory => Path.Combine(Root, "state");

    public string JournalFile => Path.Combine(StateDirectory, "journal.jsonl");

    public string ServiceStateFile => Path.Combine(StateDirectory, "service-state.json");

    public string LogsDirectory => Path.Combine(Root, "logs");
}
