using MongoDB.Bson.Serialization.Attributes;

namespace ValkyrieJwt;

internal sealed class MongoSigningKeyDocument
{
    [BsonId]
    public string Id { get; set; } = string.Empty;

    public string TenantId { get; set; } = string.Empty;

    public string KeyId { get; set; } = string.Empty;

    public string Algorithm { get; set; } = ValkyrieAlgorithms.Hs256;

    public byte[] KeyMaterial { get; set; } = Array.Empty<byte>();

    public DateTime CreatedAtUtc { get; set; }

    public DateTime? RetiresAtUtc { get; set; }

    public bool IsActive { get; set; }

    public static MongoSigningKeyDocument FromKey(ValkyrieSigningKey key)
    {
        return new MongoSigningKeyDocument
        {
            Id = $"{key.TenantId}:{key.KeyId}",
            TenantId = key.TenantId,
            KeyId = key.KeyId,
            Algorithm = key.Algorithm,
            KeyMaterial = key.ExportKeyMaterial(),
            CreatedAtUtc = key.CreatedAt.UtcDateTime,
            RetiresAtUtc = key.RetiresAt?.UtcDateTime,
            IsActive = key.IsActive
        };
    }

    public ValkyrieSigningKey ToKey()
    {
        return new ValkyrieSigningKey(
            TenantId,
            KeyId,
            Algorithm,
            KeyMaterial,
            new DateTimeOffset(DateTime.SpecifyKind(CreatedAtUtc, DateTimeKind.Utc)),
            RetiresAtUtc is null ? null : new DateTimeOffset(DateTime.SpecifyKind(RetiresAtUtc.Value, DateTimeKind.Utc)),
            IsActive);
    }
}
