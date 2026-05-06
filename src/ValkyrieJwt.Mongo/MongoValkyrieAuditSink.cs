using MongoDB.Driver;

namespace ValkyrieJwt;

public sealed class MongoValkyrieAuditSink : IValkyrieAuditSink
{
    private readonly IMongoCollection<MongoAuditEventDocument> _collection;
    private readonly MongoIndexInitializer _indexes = new();

    public MongoValkyrieAuditSink(IMongoClient client, ValkyrieMongoOptions options)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(options);

        _collection = client
            .GetDatabase(options.DatabaseName)
            .GetCollection<MongoAuditEventDocument>(options.AuditEventsCollectionName);
    }

    public async ValueTask WriteAsync(ValkyrieAuditEvent auditEvent, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await EnsureIndexesAsync(cancellationToken).ConfigureAwait(false);
        await _collection
            .InsertOneAsync(MongoAuditEventDocument.FromEvent(auditEvent), cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    private ValueTask EnsureIndexesAsync(CancellationToken cancellationToken)
    {
        return _indexes.EnsureAsync(
            async token =>
            {
                var indexes = new[]
                {
                    new CreateIndexModel<MongoAuditEventDocument>(
                        Builders<MongoAuditEventDocument>.IndexKeys.Ascending(item => item.OccurredAtUtc)),
                    new CreateIndexModel<MongoAuditEventDocument>(
                        Builders<MongoAuditEventDocument>.IndexKeys
                            .Ascending(item => item.TenantId)
                            .Ascending(item => item.Name))
                };

                await _collection.Indexes.CreateManyAsync(indexes, token).ConfigureAwait(false);
            },
            cancellationToken);
    }
}
