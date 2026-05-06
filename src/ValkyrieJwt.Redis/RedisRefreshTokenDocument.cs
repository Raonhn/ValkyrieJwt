using System.Text.Json;

namespace ValkyrieJwt;

internal sealed record RedisRefreshTokenDocument
{
    public string RefreshTokenId { get; init; } = string.Empty;

    public string FamilyId { get; init; } = string.Empty;

    public string TenantId { get; init; } = string.Empty;

    public string Subject { get; init; } = string.Empty;

    public string TokenHash { get; init; } = string.Empty;

    public string? FingerprintHash { get; init; }

    public DateTimeOffset CreatedAt { get; init; }

    public DateTimeOffset ExpiresAt { get; init; }

    public string[] Audiences { get; init; } = Array.Empty<string>();

    public string[] Roles { get; init; } = Array.Empty<string>();

    public string[] Permissions { get; init; } = Array.Empty<string>();

    public string ClaimsJson { get; init; } = "{}";

    public DateTimeOffset? ConsumedAt { get; init; }

    public string? ReplacedByRefreshTokenId { get; init; }

    public DateTimeOffset? RevokedAt { get; init; }

    public string? RevocationReason { get; init; }

    public static RedisRefreshTokenDocument FromRecord(RefreshTokenRecord record)
    {
        return new RedisRefreshTokenDocument
        {
            RefreshTokenId = record.RefreshTokenId,
            FamilyId = record.FamilyId,
            TenantId = record.TenantId,
            Subject = record.Subject,
            TokenHash = record.TokenHash,
            FingerprintHash = record.FingerprintHash,
            CreatedAt = record.CreatedAt,
            ExpiresAt = record.ExpiresAt,
            Audiences = record.Audiences.ToArray(),
            Roles = record.Roles.ToArray(),
            Permissions = record.Permissions.ToArray(),
            ClaimsJson = RedisJson.Serialize(record.Claims),
            ConsumedAt = record.ConsumedAt,
            ReplacedByRefreshTokenId = record.ReplacedByRefreshTokenId,
            RevokedAt = record.RevokedAt,
            RevocationReason = record.RevocationReason
        };
    }

    public RefreshTokenRecord ToRecord()
    {
        return new RefreshTokenRecord(
            RefreshTokenId,
            FamilyId,
            TenantId,
            Subject,
            TokenHash,
            FingerprintHash,
            CreatedAt,
            ExpiresAt)
        {
            Audiences = Audiences,
            Roles = Roles,
            Permissions = Permissions,
            Claims = DeserializeClaims(ClaimsJson),
            ConsumedAt = ConsumedAt,
            ReplacedByRefreshTokenId = ReplacedByRefreshTokenId,
            RevokedAt = RevokedAt,
            RevocationReason = RevocationReason
        };
    }

    private static IReadOnlyDictionary<string, object?> DeserializeClaims(string claimsJson)
    {
        Dictionary<string, JsonElement>? values = RedisJson.Deserialize<Dictionary<string, JsonElement>>(claimsJson);
        return values?.ToDictionary(
            item => item.Key,
            item => (object?)item.Value.Clone(),
            StringComparer.Ordinal) ?? new Dictionary<string, object?>(StringComparer.Ordinal);
    }
}
