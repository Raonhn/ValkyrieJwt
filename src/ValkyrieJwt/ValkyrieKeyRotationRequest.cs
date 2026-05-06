namespace ValkyrieJwt;

public sealed record ValkyrieKeyRotationRequest
{
    public string Algorithm { get; init; } = ValkyrieAlgorithms.Hs256;

    public string? KeyId { get; init; }

    public byte[]? KeyMaterial { get; init; }

    public DateTimeOffset? RetiresAt { get; init; }
}
