namespace ValkyrieJwt;

public sealed record ValkyrieRefreshResult
{
    public bool Succeeded { get; init; }

    public string? FailureReason { get; init; }

    public ValkyrieTokenPair? Tokens { get; init; }

    public static ValkyrieRefreshResult Success(ValkyrieTokenPair tokens)
    {
        return new ValkyrieRefreshResult
        {
            Succeeded = true,
            Tokens = tokens
        };
    }

    public static ValkyrieRefreshResult Fail(string reason)
    {
        return new ValkyrieRefreshResult
        {
            Succeeded = false,
            FailureReason = reason
        };
    }
}
