namespace ValkyrieJwt;

public sealed class ValkyrieSigningKey
{
    private readonly byte[] _keyMaterial;

    public ValkyrieSigningKey(
        string tenantId,
        string keyId,
        string algorithm,
        byte[] keyMaterial,
        DateTimeOffset createdAt,
        DateTimeOffset? retiresAt = null,
        bool isActive = true)
    {
        if (string.IsNullOrWhiteSpace(tenantId))
        {
            throw new ArgumentException("Tenant id cannot be empty.", nameof(tenantId));
        }

        if (string.IsNullOrWhiteSpace(keyId))
        {
            throw new ArgumentException("Key id cannot be empty.", nameof(keyId));
        }

        if (!ValkyrieAlgorithms.IsSupported(algorithm))
        {
            throw new ArgumentException($"Algorithm '{algorithm}' is not supported.", nameof(algorithm));
        }

        if (keyMaterial.Length < 32)
        {
            throw new ArgumentException("Signing keys should contain at least 32 bytes.", nameof(keyMaterial));
        }

        TenantId = tenantId;
        KeyId = keyId;
        Algorithm = algorithm;
        CreatedAt = createdAt;
        RetiresAt = retiresAt;
        IsActive = isActive;
        _keyMaterial = keyMaterial.ToArray();
    }

    public string TenantId { get; }

    public string KeyId { get; }

    public string Algorithm { get; }

    public DateTimeOffset CreatedAt { get; }

    public DateTimeOffset? RetiresAt { get; }

    public bool IsActive { get; }

    internal byte[] KeyMaterial => _keyMaterial;

    public byte[] ExportKeyMaterial()
    {
        return _keyMaterial.ToArray();
    }

    internal ValkyrieSigningKey WithActive(bool isActive)
    {
        return new ValkyrieSigningKey(TenantId, KeyId, Algorithm, _keyMaterial, CreatedAt, RetiresAt, isActive);
    }
}
