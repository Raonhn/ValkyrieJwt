using StackExchange.Redis;

namespace ValkyrieJwt;

public sealed class RedisValkyrieAuditSink : IValkyrieAuditSink
{
    private readonly IDatabase _database;
    private readonly ValkyrieRedisOptions _options;

    public RedisValkyrieAuditSink(IConnectionMultiplexer connection, ValkyrieRedisOptions options)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(options);

        _database = connection.GetDatabase(options.Database);
        _options = options;
    }

    public async ValueTask WriteAsync(ValkyrieAuditEvent auditEvent, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var entries = new NameValueEntry[]
        {
            new("name", auditEvent.Name),
            new("tenantId", auditEvent.TenantId ?? string.Empty),
            new("subject", auditEvent.Subject ?? string.Empty),
            new("tokenId", auditEvent.TokenId ?? string.Empty),
            new("occurredAt", auditEvent.OccurredAt.ToString("O")),
            new("data", RedisJson.Serialize(auditEvent.Data))
        };

        await _database.StreamAddAsync(_options.AuditStreamName, entries).ConfigureAwait(false);
    }
}
