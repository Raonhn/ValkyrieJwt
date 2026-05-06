using System.Security.Claims;

namespace ValkyrieJwt;

public sealed record ValkyrieValidationResult
{
    public bool Succeeded { get; init; }

    public string? FailureReason { get; init; }

    public ClaimsPrincipal? Principal { get; init; }

    public string? TokenId { get; init; }

    public string? TenantId { get; init; }

    public string? Subject { get; init; }

    public string? KeyId { get; init; }

    public DateTimeOffset? ExpiresAt { get; init; }

    public IReadOnlyCollection<string> Audiences { get; init; } = Array.Empty<string>();

    public IReadOnlyCollection<string> Roles { get; init; } = Array.Empty<string>();

    public IReadOnlyCollection<string> Permissions { get; init; } = Array.Empty<string>();

    public IReadOnlyDictionary<string, string[]> Claims { get; init; } = new Dictionary<string, string[]>();

    public string? RawPayloadJson { get; init; }

    internal static ValkyrieValidationResult Fail(string reason)
    {
        return new ValkyrieValidationResult
        {
            Succeeded = false,
            FailureReason = reason
        };
    }
}
