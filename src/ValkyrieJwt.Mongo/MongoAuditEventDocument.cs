using MongoDB.Bson.Serialization.Attributes;

namespace ValkyrieJwt;

internal sealed class MongoAuditEventDocument
{
    [BsonId]
    public string Id { get; set; } = Guid.NewGuid().ToString("N");

    public string Name { get; set; } = string.Empty;

    public string? TenantId { get; set; }

    public string? Subject { get; set; }

    public string? TokenId { get; set; }

    public DateTime OccurredAtUtc { get; set; }

    public Dictionary<string, string> Data { get; set; } = new(StringComparer.Ordinal);

    public static MongoAuditEventDocument FromEvent(ValkyrieAuditEvent auditEvent)
    {
        return new MongoAuditEventDocument
        {
            Name = auditEvent.Name,
            TenantId = auditEvent.TenantId,
            Subject = auditEvent.Subject,
            TokenId = auditEvent.TokenId,
            OccurredAtUtc = auditEvent.OccurredAt.UtcDateTime,
            Data = auditEvent.Data.ToDictionary(item => item.Key, item => item.Value, StringComparer.Ordinal)
        };
    }
}
