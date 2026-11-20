namespace Ntm.Core.Policy;

// Untrusted = reparse point, insecure ACL or redirected path.
public enum PolicySourceStatus { Ok, NotFound, TooLarge, Untrusted, ReadError }

public enum SignatureStatus { NotPresent, Valid, Invalid }

public sealed record PolicySourceData(PolicySourceStatus Status, ReadOnlyMemory<byte> Content, SignatureStatus Signature);
