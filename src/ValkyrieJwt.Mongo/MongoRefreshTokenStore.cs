using MongoDB.Driver;

namespace ValkyrieJwt;

public sealed class MongoRefreshTokenStore : IRefreshTokenStore
{
    private readonly IMongoCollection<MongoRefreshTokenDocument> _collection;
    private readonly MongoIndexInitializer _indexes = new();

    public MongoRefreshTokenStore(IMongoClient client, ValkyrieMongoOptions options)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(options);

        _collection = client
            .GetDatabase(options.DatabaseName)
            .GetCollection<MongoRefreshTokenDocument>(options.RefreshTokensCollectionName);
    }

    public async ValueTask StoreAsync(RefreshTokenRecord record, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await EnsureIndexesAsync(cancellationToken).ConfigureAwait(false);

        MongoRefreshTokenDocument document = MongoRefreshTokenDocument.FromRecord(record);
        await _collection
            .ReplaceOneAsync(
                item => item.RefreshTokenId == document.RefreshTokenId,
                document,
                new ReplaceOptions { IsUpsert = true },
                cancellationToken)
            .ConfigureAwait(false);
    }

    public async ValueTask<RefreshTokenRecord?> FindByHashAsync(
        string tokenHash,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await EnsureIndexesAsync(cancellationToken).ConfigureAwait(false);

        MongoRefreshTokenDocument? document = await _collection
            .Find(item => item.TokenHash == tokenHash)
            .FirstOrDefaultAsync(cancellationToken)
            .ConfigureAwait(false);

        return document?.ToRecord();
    }

    public async ValueTask<RefreshTokenRecord?> MarkConsumedAsync(
        string refreshTokenId,
        DateTimeOffset consumedAt,
        string replacementRefreshTokenId,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await EnsureIndexesAsync(cancellationToken).ConfigureAwait(false);

        UpdateDefinition<MongoRefreshTokenDocument> update = Builders<MongoRefreshTokenDocument>.Update
            .Set(item => item.ConsumedAtUtc, consumedAt.UtcDateTime)
            .Set(item => item.ReplacedByRefreshTokenId, replacementRefreshTokenId);

        MongoRefreshTokenDocument? document = await _collection
            .FindOneAndUpdateAsync(
                item => item.RefreshTokenId == refreshTokenId,
                update,
                new FindOneAndUpdateOptions<MongoRefreshTokenDocument>
                {
                    ReturnDocument = ReturnDocument.After
                },
                cancellationToken)
            .ConfigureAwait(false);

        return document?.ToRecord();
    }

    public async ValueTask RevokeAsync(
        string refreshTokenId,
        DateTimeOffset revokedAt,
        string reason,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await EnsureIndexesAsync(cancellationToken).ConfigureAwait(false);

        UpdateDefinition<MongoRefreshTokenDocument> update = Builders<MongoRefreshTokenDocument>.Update
            .Set(item => item.RevokedAtUtc, revokedAt.UtcDateTime)
            .Set(item => item.RevocationReason, reason);

        await _collection
            .UpdateOneAsync(item => item.RefreshTokenId == refreshTokenId, update, cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async ValueTask RevokeFamilyAsync(
        string tenantId,
        string familyId,
        DateTimeOffset revokedAt,
        string reason,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await EnsureIndexesAsync(cancellationToken).ConfigureAwait(false);

        FilterDefinition<MongoRefreshTokenDocument> filter =
            Builders<MongoRefreshTokenDocument>.Filter.Eq(item => item.TenantId, tenantId) &
            Builders<MongoRefreshTokenDocument>.Filter.Eq(item => item.FamilyId, familyId) &
            Builders<MongoRefreshTokenDocument>.Filter.Eq(item => item.RevokedAtUtc, null);

        UpdateDefinition<MongoRefreshTokenDocument> update = Builders<MongoRefreshTokenDocument>.Update
            .Set(item => item.RevokedAtUtc, revokedAt.UtcDateTime)
            .Set(item => item.RevocationReason, reason);

        await _collection.UpdateManyAsync(filter, update, cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    private ValueTask EnsureIndexesAsync(CancellationToken cancellationToken)
    {
        return _indexes.EnsureAsync(
            async token =>
            {
                var indexes = new[]
                {
                    new CreateIndexModel<MongoRefreshTokenDocument>(
                        Builders<MongoRefreshTokenDocument>.IndexKeys.Ascending(item => item.TokenHash),
                        new CreateIndexOptions { Unique = true }),
                    new CreateIndexModel<MongoRefreshTokenDocument>(
                        Builders<MongoRefreshTokenDocument>.IndexKeys
                            .Ascending(item => item.TenantId)
                            .Ascending(item => item.FamilyId)),
                    new CreateIndexModel<MongoRefreshTokenDocument>(
                        Builders<MongoRefreshTokenDocument>.IndexKeys.Ascending(item => item.ExpiresAtUtc),
                        new CreateIndexOptions { ExpireAfter = TimeSpan.Zero })
                };

                await _collection.Indexes.CreateManyAsync(indexes, token).ConfigureAwait(false);
            },
            cancellationToken);
    }
}
