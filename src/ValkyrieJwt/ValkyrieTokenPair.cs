namespace ValkyrieJwt;

public sealed record ValkyrieTokenPair(
    string AccessToken,
    string AccessTokenId,
    DateTimeOffset AccessTokenExpiresAt,
    string? RefreshToken,
    string? RefreshTokenId,
    DateTimeOffset? RefreshTokenExpiresAt,
    string TenantId,
    string Subject,
    string KeyId);
