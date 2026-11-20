namespace Ntm.Ui.ViewModels;

// Immutable display rows bound by the screens; every member is already-formatted Italian text.
public sealed record InterfaceRow(string Name, string Type, string Status, string Addresses, string Gateways);

// Id is the raw probe id exactly as received: it is sent back verbatim to the service.
public sealed record ProbeRow(string Id, string KindLabel);

public sealed record ProbeResultRow(string ProbeId, string ContextLabel, string OutcomeLabel, string DurationText, string CodeMessage);

public sealed record DiffRow(string ChangeLabel, string SubjectLabel, string AttributionLabel, string Summary);

public sealed record EventRow(string TimeText, string EventId, string SeverityLabel, string Code, string Summary);

public sealed record PolicyRuleRow(string Id, string Kind, string Summary);
