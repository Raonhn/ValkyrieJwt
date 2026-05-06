namespace ValkyrieJwt;

public sealed record ValkyrieTokenRequest(string TenantId, string Subject)
{
    public IReadOnlyCollection<string> Audiences { get; init; } = Array.Empty<string>();

    public IReadOnlyCollection<string> Roles { get; init; } = Array.Empty<string>();

    public IReadOnlyCollection<string> Permissions { get; init; } = Array.Empty<string>();

    public IReadOnlyDictionary<string, object?> Claims { get; init; } = new Dictionary<string, object?>();

    public string? Fingerprint { get; init; }

    public IReadOnlyDictionary<string, string> AuditData { get; init; } = new Dictionary<string, string>();
}
