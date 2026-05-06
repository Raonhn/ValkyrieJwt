namespace ValkyrieJwt;

public interface IRefreshTokenStore
{
    ValueTask StoreAsync(RefreshTokenRecord record, CancellationToken cancellationToken = default);

    ValueTask<RefreshTokenRecord?> FindByHashAsync(string tokenHash, CancellationToken cancellationToken = default);

    ValueTask<RefreshTokenRecord?> MarkConsumedAsync(
        string refreshTokenId,
        DateTimeOffset consumedAt,
        string replacementRefreshTokenId,
        CancellationToken cancellationToken = default);

    ValueTask RevokeAsync(
        string refreshTokenId,
        DateTimeOffset revokedAt,
        string reason,
        CancellationToken cancellationToken = default);

    ValueTask RevokeFamilyAsync(
        string tenantId,
        string familyId,
        DateTimeOffset revokedAt,
        string reason,
        CancellationToken cancellationToken = default);
}
