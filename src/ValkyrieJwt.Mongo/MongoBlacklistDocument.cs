using MongoDB.Bson.Serialization.Attributes;

namespace ValkyrieJwt;

internal sealed class MongoBlacklistDocument
{
    [BsonId]
    public string TokenId { get; set; } = string.Empty;

    public DateTime ExpiresAtUtc { get; set; }

    public string Reason { get; set; } = string.Empty;
}
