using System.Collections.Concurrent;
using ValkyrieJwt.Internal;

namespace ValkyrieJwt;

public sealed class InMemoryTenantSigningKeyStore : ITenantSigningKeyStore
{
    private readonly ConcurrentDictionary<string, List<ValkyrieSigningKey>> _keys = new(StringComparer.Ordinal);
    private readonly IValkyrieClock _clock;
    private readonly object _gate = new();

    public InMemoryTenantSigningKeyStore(IValkyrieClock? clock = null)
    {
        _clock = clock ?? new SystemValkyrieClock();
    }

    public ValueTask<ValkyrieSigningKey> GetActiveKeyAsync(string tenantId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateTenant(tenantId);

        lock (_gate)
        {
            List<ValkyrieSigningKey> keys = _keys.GetOrAdd(tenantId, _ => new List<ValkyrieSigningKey>());
            ValkyrieSigningKey? active = keys
                .Where(key => key.IsActive && (key.RetiresAt is null || key.RetiresAt > _clock.UtcNow))
                .OrderByDescending(key => key.CreatedAt)
                .FirstOrDefault();

            if (active is not null)
            {
                return ValueTask.FromResult(active);
            }

            return ValueTask.FromResult(RotateLocked(tenantId, null));
        }
    }

    public ValueTask<ValkyrieSigningKey?> FindKeyAsync(string tenantId, string keyId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateTenant(tenantId);

        if (string.IsNullOrWhiteSpace(keyId))
        {
            return ValueTask.FromResult<ValkyrieSigningKey?>(null);
        }

        lock (_gate)
        {
            if (!_keys.TryGetValue(tenantId, out List<ValkyrieSigningKey>? keys))
            {
                return ValueTask.FromResult<ValkyrieSigningKey?>(null);
            }

            ValkyrieSigningKey? key = keys.FirstOrDefault(item => item.KeyId == keyId);
            return ValueTask.FromResult(key);
        }
    }

    public ValueTask<ValkyrieSigningKey> RotateAsync(
        string tenantId,
        ValkyrieKeyRotationRequest? request = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateTenant(tenantId);

        lock (_gate)
        {
            return ValueTask.FromResult(RotateLocked(tenantId, request));
        }
    }

    private ValkyrieSigningKey RotateLocked(string tenantId, ValkyrieKeyRotationRequest? request)
    {
        request ??= new ValkyrieKeyRotationRequest();

        if (!ValkyrieAlgorithms.IsSupported(request.Algorithm))
        {
            throw new ArgumentException($"Algorithm '{request.Algorithm}' is not supported.", nameof(request));
        }

        List<ValkyrieSigningKey> keys = _keys.GetOrAdd(tenantId, _ => new List<ValkyrieSigningKey>());
        for (int index = 0; index < keys.Count; index++)
        {
            keys[index] = keys[index].WithActive(false);
        }

        var key = new ValkyrieSigningKey(
            tenantId,
            request.KeyId ?? $"vk_{Guid.NewGuid():N}",
            request.Algorithm,
            request.KeyMaterial ?? CryptoUtilities.CreateRandomKey(),
            _clock.UtcNow,
            request.RetiresAt,
            isActive: true);

        keys.Add(key);
        return key;
    }

    private static void ValidateTenant(string tenantId)
    {
        if (string.IsNullOrWhiteSpace(tenantId))
        {
            throw new ArgumentException("Tenant id cannot be empty.", nameof(tenantId));
        }
    }
}
