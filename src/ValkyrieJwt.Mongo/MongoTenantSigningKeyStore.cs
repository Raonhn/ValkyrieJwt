using System.Security.Cryptography;
using MongoDB.Driver;

namespace ValkyrieJwt;

public sealed class MongoTenantSigningKeyStore : ITenantSigningKeyStore
{
    private readonly IMongoCollection<MongoSigningKeyDocument> _collection;
    private readonly IValkyrieClock _clock;
    private readonly MongoIndexInitializer _indexes = new();

    public MongoTenantSigningKeyStore(
        IMongoClient client,
        ValkyrieMongoOptions options,
        IValkyrieClock? clock = null)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(options);

        _collection = client
            .GetDatabase(options.DatabaseName)
            .GetCollection<MongoSigningKeyDocument>(options.SigningKeysCollectionName);
        _clock = clock ?? new SystemValkyrieClock();
    }

    public async ValueTask<ValkyrieSigningKey> GetActiveKeyAsync(
        string tenantId,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateTenant(tenantId);
        await EnsureIndexesAsync(cancellationToken).ConfigureAwait(false);

        DateTime now = _clock.UtcNow.UtcDateTime;
        FilterDefinition<MongoSigningKeyDocument> filter =
            Builders<MongoSigningKeyDocument>.Filter.Eq(key => key.TenantId, tenantId) &
            Builders<MongoSigningKeyDocument>.Filter.Eq(key => key.IsActive, true) &
            (Builders<MongoSigningKeyDocument>.Filter.Eq(key => key.RetiresAtUtc, null) |
                Builders<MongoSigningKeyDocument>.Filter.Gt(key => key.RetiresAtUtc, now));

        MongoSigningKeyDocument? active = await _collection
            .Find(filter)
            .SortByDescending(key => key.CreatedAtUtc)
            .FirstOrDefaultAsync(cancellationToken)
            .ConfigureAwait(false);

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
        await EnsureIndexesAsync(cancellationToken).ConfigureAwait(false);

        if (string.IsNullOrWhiteSpace(keyId))
        {
            return null;
        }

        MongoSigningKeyDocument? document = await _collection
            .Find(key => key.TenantId == tenantId && key.KeyId == keyId)
            .FirstOrDefaultAsync(cancellationToken)
            .ConfigureAwait(false);

        return document?.ToKey();
    }

    public async ValueTask<ValkyrieSigningKey> RotateAsync(
        string tenantId,
        ValkyrieKeyRotationRequest? request = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateTenant(tenantId);
        await EnsureIndexesAsync(cancellationToken).ConfigureAwait(false);

        request ??= new ValkyrieKeyRotationRequest();
        if (!ValkyrieAlgorithms.IsSupported(request.Algorithm))
        {
            throw new ArgumentException($"Algorithm '{request.Algorithm}' is not supported.", nameof(request));
        }

        await _collection
            .UpdateManyAsync(
                key => key.TenantId == tenantId && key.IsActive,
                Builders<MongoSigningKeyDocument>.Update.Set(key => key.IsActive, false),
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        var signingKey = new ValkyrieSigningKey(
            tenantId,
            request.KeyId ?? $"vk_{Guid.NewGuid():N}",
            request.Algorithm,
            request.KeyMaterial ?? RandomNumberGenerator.GetBytes(64),
            _clock.UtcNow,
            request.RetiresAt,
            isActive: true);

        await _collection
            .InsertOneAsync(MongoSigningKeyDocument.FromKey(signingKey), cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        return signingKey;
    }

    private ValueTask EnsureIndexesAsync(CancellationToken cancellationToken)
    {
        return _indexes.EnsureAsync(
            async token =>
            {
                var indexes = new[]
                {
                    new CreateIndexModel<MongoSigningKeyDocument>(
                        Builders<MongoSigningKeyDocument>.IndexKeys
                            .Ascending(key => key.TenantId)
                            .Ascending(key => key.KeyId),
                        new CreateIndexOptions { Unique = true }),
                    new CreateIndexModel<MongoSigningKeyDocument>(
                        Builders<MongoSigningKeyDocument>.IndexKeys
                            .Ascending(key => key.TenantId)
                            .Ascending(key => key.IsActive))
                };

                await _collection.Indexes.CreateManyAsync(indexes, token).ConfigureAwait(false);
            },
            cancellationToken);
    }

    private static void ValidateTenant(string tenantId)
    {
        if (string.IsNullOrWhiteSpace(tenantId))
        {
            throw new ArgumentException("Tenant id cannot be empty.", nameof(tenantId));
        }
    }
}
