namespace ValkyrieJwt;

public interface ITenantSigningKeyStore
{
    ValueTask<ValkyrieSigningKey> GetActiveKeyAsync(string tenantId, CancellationToken cancellationToken = default);

    ValueTask<ValkyrieSigningKey?> FindKeyAsync(string tenantId, string keyId, CancellationToken cancellationToken = default);

    ValueTask<ValkyrieSigningKey> RotateAsync(
        string tenantId,
        ValkyrieKeyRotationRequest? request = null,
        CancellationToken cancellationToken = default);
}
