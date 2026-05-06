namespace ValkyrieJwt;

public sealed class ValkyrieMongoOptions
{
    public string DatabaseName { get; set; } = "valkyrie_jwt";

    public string SigningKeysCollectionName { get; set; } = "valkyrie_signing_keys";

    public string RefreshTokensCollectionName { get; set; } = "valkyrie_refresh_tokens";

    public string BlacklistCollectionName { get; set; } = "valkyrie_blacklist";

    public string AuditEventsCollectionName { get; set; } = "valkyrie_audit_events";
}
