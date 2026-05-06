using System.Text.Json;
using MongoDB.Bson.Serialization.Attributes;

namespace ValkyrieJwt;

internal sealed class MongoRefreshTokenDocument
{
    [BsonId]
    public string RefreshTokenId { get; set; } = string.Empty;

    public string FamilyId { get; set; } = string.Empty;

    public string TenantId { get; set; } = string.Empty;

    public string Subject { get; set; } = string.Empty;

    public string TokenHash { get; set; } = string.Empty;

    public string? FingerprintHash { get; set; }

    public DateTime CreatedAtUtc { get; set; }

    public DateTime ExpiresAtUtc { get; set; }

    public string[] Audiences { get; set; } = Array.Empty<string>();

    public string[] Roles { get; set; } = Array.Empty<string>();

    public string[] Permissions { get; set; } = Array.Empty<string>();

    public string ClaimsJson { get; set; } = "{}";

    public DateTime? ConsumedAtUtc { get; set; }

    public string? ReplacedByRefreshTokenId { get; set; }

    public DateTime? RevokedAtUtc { get; set; }

    public string? RevocationReason { get; set; }

    public static MongoRefreshTokenDocument FromRecord(RefreshTokenRecord record)
    {
        return new MongoRefreshTokenDocument
        {
            RefreshTokenId = record.RefreshTokenId,
            FamilyId = record.FamilyId,
            TenantId = record.TenantId,
            Subject = record.Subject,
            TokenHash = record.TokenHash,
            FingerprintHash = record.FingerprintHash,
            CreatedAtUtc = record.CreatedAt.UtcDateTime,
            ExpiresAtUtc = record.ExpiresAt.UtcDateTime,
            Audiences = record.Audiences.ToArray(),
            Roles = record.Roles.ToArray(),
            Permissions = record.Permissions.ToArray(),
            ClaimsJson = MongoJson.Serialize(record.Claims),
            ConsumedAtUtc = record.ConsumedAt?.UtcDateTime,
            ReplacedByRefreshTokenId = record.ReplacedByRefreshTokenId,
            RevokedAtUtc = record.RevokedAt?.UtcDateTime,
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
            ToOffset(CreatedAtUtc),
            ToOffset(ExpiresAtUtc))
        {
            Audiences = Audiences,
            Roles = Roles,
            Permissions = Permissions,
            Claims = DeserializeClaims(ClaimsJson),
            ConsumedAt = ConsumedAtUtc is null ? null : ToOffset(ConsumedAtUtc.Value),
            ReplacedByRefreshTokenId = ReplacedByRefreshTokenId,
            RevokedAt = RevokedAtUtc is null ? null : ToOffset(RevokedAtUtc.Value),
            RevocationReason = RevocationReason
        };
    }

    private static DateTimeOffset ToOffset(DateTime value)
    {
        return new DateTimeOffset(DateTime.SpecifyKind(value, DateTimeKind.Utc));
    }

    private static IReadOnlyDictionary<string, object?> DeserializeClaims(string claimsJson)
    {
        Dictionary<string, JsonElement>? values = MongoJson.Deserialize<Dictionary<string, JsonElement>>(claimsJson);
        return values?.ToDictionary(
            item => item.Key,
            item => (object?)item.Value.Clone(),
            StringComparer.Ordinal) ?? new Dictionary<string, object?>(StringComparer.Ordinal);
    }
}
