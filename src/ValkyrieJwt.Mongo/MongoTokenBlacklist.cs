using MongoDB.Driver;

namespace ValkyrieJwt;

public sealed class MongoTokenBlacklist : ITokenBlacklist
{
    private readonly IMongoCollection<MongoBlacklistDocument> _collection;
    private readonly MongoIndexInitializer _indexes = new();

    public MongoTokenBlacklist(IMongoClient client, ValkyrieMongoOptions options)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(options);

        _collection = client
            .GetDatabase(options.DatabaseName)
            .GetCollection<MongoBlacklistDocument>(options.BlacklistCollectionName);
    }

    public async ValueTask<bool> IsRevokedAsync(
        string tokenId,
        DateTimeOffset now,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await EnsureIndexesAsync(cancellationToken).ConfigureAwait(false);

        return await _collection
            .Find(item => item.TokenId == tokenId && item.ExpiresAtUtc > now.UtcDateTime)
            .AnyAsync(cancellationToken)
            .ConfigureAwait(false);
    }

    public async ValueTask RevokeAsync(
        string tokenId,
        DateTimeOffset expiresAt,
        string reason,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await EnsureIndexesAsync(cancellationToken).ConfigureAwait(false);

        if (expiresAt <= DateTimeOffset.UtcNow)
        {
            return;
        }

        var document = new MongoBlacklistDocument
        {
            TokenId = tokenId,
            ExpiresAtUtc = expiresAt.UtcDateTime,
            Reason = reason
        };

        await _collection
            .ReplaceOneAsync(
                item => item.TokenId == tokenId,
                document,
                new ReplaceOptions { IsUpsert = true },
                cancellationToken)
            .ConfigureAwait(false);
    }

    private ValueTask EnsureIndexesAsync(CancellationToken cancellationToken)
    {
        return _indexes.EnsureAsync(
            async token =>
            {
                var index = new CreateIndexModel<MongoBlacklistDocument>(
                    Builders<MongoBlacklistDocument>.IndexKeys.Ascending(item => item.ExpiresAtUtc),
                    new CreateIndexOptions { ExpireAfter = TimeSpan.Zero });

                await _collection.Indexes.CreateOneAsync(index, cancellationToken: token).ConfigureAwait(false);
            },
            cancellationToken);
    }
}
