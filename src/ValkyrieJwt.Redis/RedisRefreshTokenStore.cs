using StackExchange.Redis;

namespace ValkyrieJwt;

public sealed class RedisRefreshTokenStore : IRefreshTokenStore
{
    private readonly IDatabase _database;
    private readonly RedisKeyNames _keys;

    public RedisRefreshTokenStore(IConnectionMultiplexer connection, ValkyrieRedisOptions options)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(options);

        _database = connection.GetDatabase(options.Database);
        _keys = new RedisKeyNames(options);
    }

    public async ValueTask StoreAsync(RefreshTokenRecord record, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        TimeSpan? ttl = GetTtl(record.ExpiresAt);
        if (ttl is null)
        {
            return;
        }

        RedisRefreshTokenDocument document = RedisRefreshTokenDocument.FromRecord(record);
        string json = RedisJson.Serialize(document);

        await _database.StringSetAsync(_keys.RefreshByHash(record.TokenHash), json, ttl.Value).ConfigureAwait(false);
        await _database.StringSetAsync(_keys.RefreshHashById(record.RefreshTokenId), record.TokenHash, ttl.Value).ConfigureAwait(false);
        await _database.SetAddAsync(_keys.RefreshFamily(record.TenantId, record.FamilyId), record.RefreshTokenId).ConfigureAwait(false);
        await _database.KeyExpireAsync(_keys.RefreshFamily(record.TenantId, record.FamilyId), ttl.Value).ConfigureAwait(false);
    }

    public async ValueTask<RefreshTokenRecord?> FindByHashAsync(
        string tokenHash,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        RedisValue value = await _database.StringGetAsync(_keys.RefreshByHash(tokenHash)).ConfigureAwait(false);
        if (value.IsNullOrEmpty)
        {
            return null;
        }

        return RedisJson.Deserialize<RedisRefreshTokenDocument>(value!)?.ToRecord();
    }

    public async ValueTask<RefreshTokenRecord?> MarkConsumedAsync(
        string refreshTokenId,
        DateTimeOffset consumedAt,
        string replacementRefreshTokenId,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        RedisRefreshTokenDocument? document = await FindDocumentByIdAsync(refreshTokenId).ConfigureAwait(false);
        if (document is null)
        {
            return null;
        }

        RedisRefreshTokenDocument updated = document with
        {
            ConsumedAt = consumedAt,
            ReplacedByRefreshTokenId = replacementRefreshTokenId
        };

        await StoreDocumentAsync(updated).ConfigureAwait(false);
        return updated.ToRecord();
    }

    public async ValueTask RevokeAsync(
        string refreshTokenId,
        DateTimeOffset revokedAt,
        string reason,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        RedisRefreshTokenDocument? document = await FindDocumentByIdAsync(refreshTokenId).ConfigureAwait(false);
        if (document is null)
        {
            return;
        }

        await StoreDocumentAsync(document with
        {
            RevokedAt = revokedAt,
            RevocationReason = reason
        }).ConfigureAwait(false);
    }

    public async ValueTask RevokeFamilyAsync(
        string tenantId,
        string familyId,
        DateTimeOffset revokedAt,
        string reason,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        RedisValue[] refreshTokenIds = await _database.SetMembersAsync(_keys.RefreshFamily(tenantId, familyId)).ConfigureAwait(false);
        foreach (RedisValue refreshTokenId in refreshTokenIds)
        {
            cancellationToken.ThrowIfCancellationRequested();
            RedisRefreshTokenDocument? document = await FindDocumentByIdAsync(refreshTokenId!).ConfigureAwait(false);
            if (document is not null && document.RevokedAt is null)
            {
                await StoreDocumentAsync(document with
                {
                    RevokedAt = revokedAt,
                    RevocationReason = reason
                }).ConfigureAwait(false);
            }
        }
    }

    private async Task<RedisRefreshTokenDocument?> FindDocumentByIdAsync(string refreshTokenId)
    {
        RedisValue hash = await _database.StringGetAsync(_keys.RefreshHashById(refreshTokenId)).ConfigureAwait(false);
        return hash.IsNullOrEmpty ? null : await FindDocumentByHashAsync(hash!).ConfigureAwait(false);
    }

    private async Task<RedisRefreshTokenDocument?> FindDocumentByHashAsync(string tokenHash)
    {
        RedisValue value = await _database.StringGetAsync(_keys.RefreshByHash(tokenHash)).ConfigureAwait(false);
        return value.IsNullOrEmpty ? null : RedisJson.Deserialize<RedisRefreshTokenDocument>(value!);
    }

    private async Task StoreDocumentAsync(RedisRefreshTokenDocument document)
    {
        TimeSpan? ttl = GetTtl(document.ExpiresAt);
        if (ttl is null)
        {
            return;
        }

        string json = RedisJson.Serialize(document);
        await _database.StringSetAsync(_keys.RefreshByHash(document.TokenHash), json, ttl.Value).ConfigureAwait(false);
        await _database.StringSetAsync(_keys.RefreshHashById(document.RefreshTokenId), document.TokenHash, ttl.Value).ConfigureAwait(false);
        await _database.SetAddAsync(_keys.RefreshFamily(document.TenantId, document.FamilyId), document.RefreshTokenId).ConfigureAwait(false);
        await _database.KeyExpireAsync(_keys.RefreshFamily(document.TenantId, document.FamilyId), ttl.Value).ConfigureAwait(false);
    }

    private static TimeSpan? GetTtl(DateTimeOffset expiresAt)
    {
        TimeSpan ttl = expiresAt - DateTimeOffset.UtcNow;
        return ttl <= TimeSpan.Zero ? null : ttl;
    }
}
