using StackExchange.Redis;

namespace ValkyrieJwt;

public sealed class RedisTokenBlacklist : ITokenBlacklist
{
    private readonly IDatabase _database;
    private readonly RedisKeyNames _keys;

    public RedisTokenBlacklist(IConnectionMultiplexer connection, ValkyrieRedisOptions options)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(options);

        _database = connection.GetDatabase(options.Database);
        _keys = new RedisKeyNames(options);
    }

    public async ValueTask<bool> IsRevokedAsync(
        string tokenId,
        DateTimeOffset now,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return await _database.KeyExistsAsync(_keys.Blacklist(tokenId)).ConfigureAwait(false);
    }

    public async ValueTask RevokeAsync(
        string tokenId,
        DateTimeOffset expiresAt,
        string reason,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        TimeSpan ttl = expiresAt - DateTimeOffset.UtcNow;
        if (ttl <= TimeSpan.Zero)
        {
            return;
        }

        await _database.StringSetAsync(_keys.Blacklist(tokenId), reason, ttl).ConfigureAwait(false);
    }
}
