namespace ValkyrieJwt;

public sealed record ValkyrieAuditEvent(
    string Name,
    string? TenantId,
    string? Subject,
    string? TokenId,
    DateTimeOffset OccurredAt,
    IReadOnlyDictionary<string, string> Data);

public static class ValkyrieAuditEventNames
{
    public const string TokenIssued = "token.issued";
    public const string TokenValidated = "token.validated";
    public const string TokenRejected = "token.rejected";
    public const string AccessTokenRevoked = "access-token.revoked";
    public const string RefreshTokenRotated = "refresh-token.rotated";
    public const string RefreshTokenRevoked = "refresh-token.revoked";
    public const string RefreshTokenReplayDetected = "refresh-token.replay-detected";
    public const string KeyRotated = "key.rotated";
}
