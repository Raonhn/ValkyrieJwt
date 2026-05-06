namespace ValkyrieJwt;

public interface ITokenBlacklist
{
    ValueTask<bool> IsRevokedAsync(string tokenId, DateTimeOffset now, CancellationToken cancellationToken = default);

    ValueTask RevokeAsync(
        string tokenId,
        DateTimeOffset expiresAt,
        string reason,
        CancellationToken cancellationToken = default);
}
