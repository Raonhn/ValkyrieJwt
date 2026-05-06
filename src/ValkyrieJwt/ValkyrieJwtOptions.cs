namespace ValkyrieJwt;

public sealed record ValkyrieJwtOptions
{
    public string Issuer { get; init; } = "ValkyrieJwt";

    public TimeSpan AccessTokenLifetime { get; init; } = TimeSpan.FromMinutes(15);

    public TimeSpan RefreshTokenLifetime { get; init; } = TimeSpan.FromDays(30);

    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromMinutes(1);

    public bool IssueRefreshTokens { get; init; } = true;

    public bool RequireFingerprint { get; init; } = false;

    public int RefreshTokenBytes { get; init; } = 64;

    public ValkyrieTokenProtection TokenProtection { get; init; } = ValkyrieTokenProtection.Signed;

    public string ContentEncryptionAlgorithm { get; init; } = ValkyrieEncryptionAlgorithms.A256Gcm;

    internal void Validate()
    {
        if (string.IsNullOrWhiteSpace(Issuer))
        {
            throw new ArgumentException("Issuer cannot be empty.", nameof(Issuer));
        }

        if (AccessTokenLifetime <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(AccessTokenLifetime), "Access token lifetime must be positive.");
        }

        if (RefreshTokenLifetime <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(RefreshTokenLifetime), "Refresh token lifetime must be positive.");
        }

        if (ClockSkew < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(ClockSkew), "Clock skew cannot be negative.");
        }

        if (RefreshTokenBytes < 32)
        {
            throw new ArgumentOutOfRangeException(nameof(RefreshTokenBytes), "Refresh tokens should use at least 32 random bytes.");
        }

        if (!ValkyrieEncryptionAlgorithms.IsSupported(ContentEncryptionAlgorithm))
        {
            throw new ArgumentException($"Content encryption algorithm '{ContentEncryptionAlgorithm}' is not supported.", nameof(ContentEncryptionAlgorithm));
        }
    }
}
