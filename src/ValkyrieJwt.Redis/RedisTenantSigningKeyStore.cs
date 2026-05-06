using System.Security.Cryptography;
using StackExchange.Redis;

namespace ValkyrieJwt;

public sealed class RedisTenantSigningKeyStore : ITenantSigningKeyStore
{
    private readonly IDatabase _database;
    private readonly IValkyrieClock _clock;
    private readonly ValkyrieRedisOptions _options;
    private readonly RedisKeyNames _keys;

    public RedisTenantSigningKeyStore(
        IConnectionMultiplexer connection,
        ValkyrieRedisOptions options,
        IValkyrieClock? clock = null)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(options);

        _database = connection.GetDatabase(options.Database);
        _clock = clock ?? new SystemValkyrieClock();
        _options = options;
        _keys = new RedisKeyNames(options);
    }

    public async ValueTask<ValkyrieSigningKey> GetActiveKeyAsync(
        string tenantId,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateTenant(tenantId);

        List<RedisSigningKeyDocument> keys = await ReadKeysAsync(tenantId).ConfigureAwait(false);
        RedisSigningKeyDocument? active = keys
            .Where(key => key.IsActive && (key.RetiresAt is null || key.RetiresAt > _clock.UtcNow))
            .OrderByDescending(key => key.CreatedAt)
            .FirstOrDefault();

        return active is not null
            ? active.ToKey()
            : await RotateAsync(tenantId, null, cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask<ValkyrieSigningKey?> FindKeyAsync(
        string tenantId,
        string keyId,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateTenant(tenantId);

        if (string.IsNullOrWhiteSpace(keyId))
        {
            return null;
        }

        List<RedisSigningKeyDocument> keys = await ReadKeysAsync(tenantId).ConfigureAwait(false);
        return keys.FirstOrDefault(key => key.KeyId == keyId)?.ToKey();
    }

    public async ValueTask<ValkyrieSigningKey> RotateAsync(
        string tenantId,
        ValkyrieKeyRotationRequest? request = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateTenant(tenantId);

        return await WithTenantLockAsync(
            tenantId,
            async () =>
            {
                request ??= new ValkyrieKeyRotationRequest();
                if (!ValkyrieAlgorithms.IsSupported(request.Algorithm))
                {
                    throw new ArgumentException($"Algorithm '{request.Algorithm}' is not supported.", nameof(request));
                }

                List<RedisSigningKeyDocument> keys = await ReadKeysAsync(tenantId).ConfigureAwait(false);
                keys = keys.Select(key => key with { IsActive = false }).ToList();

                var signingKey = new ValkyrieSigningKey(
                    tenantId,
                    request.KeyId ?? $"vk_{Guid.NewGuid():N}",
                    request.Algorithm,
                    request.KeyMaterial ?? RandomNumberGenerator.GetBytes(64),
                    _clock.UtcNow,
                    request.RetiresAt,
                    isActive: true);

                keys.Add(RedisSigningKeyDocument.FromKey(signingKey));
                await WriteKeysAsync(tenantId, keys).ConfigureAwait(false);
                return signingKey;
            },
            cancellationToken).ConfigureAwait(false);
    }

    private async Task<List<RedisSigningKeyDocument>> ReadKeysAsync(string tenantId)
    {
        RedisValue value = await _database.StringGetAsync(_keys.TenantKeys(tenantId)).ConfigureAwait(false);
        if (value.IsNullOrEmpty)
        {
            return new List<RedisSigningKeyDocument>();
        }

        return RedisJson.Deserialize<List<RedisSigningKeyDocument>>(value!) ??
            new List<RedisSigningKeyDocument>();
    }

    private Task WriteKeysAsync(string tenantId, List<RedisSigningKeyDocument> keys)
    {
        return _database.StringSetAsync(_keys.TenantKeys(tenantId), RedisJson.Serialize(keys));
    }

    private async Task<TValue> WithTenantLockAsync<TValue>(
        string tenantId,
        Func<Task<TValue>> action,
        CancellationToken cancellationToken)
    {
        string lockKey = _keys.TenantKeysLock(tenantId);
        string lockValue = Guid.NewGuid().ToString("N");
        DateTimeOffset deadline = _clock.UtcNow.Add(_options.LockTimeout);

        while (_clock.UtcNow <= deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (await _database.LockTakeAsync(lockKey, lockValue, _options.LockTimeout).ConfigureAwait(false))
            {
                try
                {
                    return await action().ConfigureAwait(false);
                }
                finally
                {
                    await _database.LockReleaseAsync(lockKey, lockValue).ConfigureAwait(false);
                }
            }

            await Task.Delay(_options.LockRetryDelay, cancellationToken).ConfigureAwait(false);
        }

        throw new TimeoutException($"Could not acquire Redis lock for tenant '{tenantId}'.");
    }

    private static void ValidateTenant(string tenantId)
    {
        if (string.IsNullOrWhiteSpace(tenantId))
        {
            throw new ArgumentException("Tenant id cannot be empty.", nameof(tenantId));
        }
    }
}
