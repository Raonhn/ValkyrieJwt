namespace ValkyrieJwt;

public sealed record ValkyrieTokenValidationParameters
{
    public string? ExpectedTenantId { get; init; }

    public string? ExpectedAudience { get; init; }

    public string? Fingerprint { get; init; }

    public bool SkipBlacklist { get; init; }
}
