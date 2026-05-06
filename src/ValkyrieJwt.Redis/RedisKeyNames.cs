namespace ValkyrieJwt;

internal sealed class RedisKeyNames
{
    private readonly string _prefix;

    public RedisKeyNames(ValkyrieRedisOptions options)
    {
        _prefix = options.NormalizedPrefix;
    }

    public string TenantKeys(string tenantId) => $"{_prefix}:keys:{tenantId}";

    public string TenantKeysLock(string tenantId) => $"{_prefix}:locks:keys:{tenantId}";

    public string RefreshByHash(string tokenHash) => $"{_prefix}:refresh:hash:{tokenHash}";

    public string RefreshHashById(string refreshTokenId) => $"{_prefix}:refresh:id:{refreshTokenId}";

    public string RefreshFamily(string tenantId, string familyId) => $"{_prefix}:refresh:family:{tenantId}:{familyId}";

    public string RefreshLock(string refreshTokenId) => $"{_prefix}:locks:refresh:{refreshTokenId}";

    public string Blacklist(string tokenId) => $"{_prefix}:blacklist:{tokenId}";
}
