namespace ValkyrieJwt;

public sealed record RefreshTokenRecord(
    string RefreshTokenId,
    string FamilyId,
    string TenantId,
    string Subject,
    string TokenHash,
    string? FingerprintHash,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt)
{
    public IReadOnlyCollection<string> Audiences { get; init; } = Array.Empty<string>();

    public IReadOnlyCollection<string> Roles { get; init; } = Array.Empty<string>();

    public IReadOnlyCollection<string> Permissions { get; init; } = Array.Empty<string>();

    public IReadOnlyDictionary<string, object?> Claims { get; init; } = new Dictionary<string, object?>();

    public DateTimeOffset? ConsumedAt { get; init; }

    public string? ReplacedByRefreshTokenId { get; init; }

    public DateTimeOffset? RevokedAt { get; init; }

    public string? RevocationReason { get; init; }
}
