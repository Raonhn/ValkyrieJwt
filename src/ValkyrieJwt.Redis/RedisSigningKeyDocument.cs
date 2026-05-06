namespace ValkyrieJwt;

internal sealed record RedisSigningKeyDocument
{
    public string TenantId { get; init; } = string.Empty;

    public string KeyId { get; init; } = string.Empty;

    public string Algorithm { get; init; } = ValkyrieAlgorithms.Hs256;

    public string KeyMaterial { get; init; } = string.Empty;

    public DateTimeOffset CreatedAt { get; init; }

    public DateTimeOffset? RetiresAt { get; init; }

    public bool IsActive { get; init; }

    public static RedisSigningKeyDocument FromKey(ValkyrieSigningKey key)
    {
        return new RedisSigningKeyDocument
        {
            TenantId = key.TenantId,
            KeyId = key.KeyId,
            Algorithm = key.Algorithm,
            KeyMaterial = Convert.ToBase64String(key.ExportKeyMaterial()),
            CreatedAt = key.CreatedAt,
            RetiresAt = key.RetiresAt,
            IsActive = key.IsActive
        };
    }

    public ValkyrieSigningKey ToKey()
    {
        return new ValkyrieSigningKey(
            TenantId,
            KeyId,
            Algorithm,
            Convert.FromBase64String(KeyMaterial),
            CreatedAt,
            RetiresAt,
            IsActive);
    }
}
