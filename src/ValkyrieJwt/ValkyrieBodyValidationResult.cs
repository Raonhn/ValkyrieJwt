namespace ValkyrieJwt;

public sealed record ValkyrieBodyValidationResult<TBody>
    where TBody : ValkyrieJwtBody
{
    public bool Succeeded { get; init; }

    public string? FailureReason { get; init; }

    public TBody? Body { get; init; }

    public ValkyrieValidationResult? Validation { get; init; }

    internal static ValkyrieBodyValidationResult<TBody> Success(TBody body, ValkyrieValidationResult validation)
    {
        return new ValkyrieBodyValidationResult<TBody>
        {
            Succeeded = true,
            Body = body,
            Validation = validation
        };
    }

    internal static ValkyrieBodyValidationResult<TBody> Fail(string reason, ValkyrieValidationResult? validation = null)
    {
        return new ValkyrieBodyValidationResult<TBody>
        {
            Succeeded = false,
            FailureReason = reason,
            Validation = validation
        };
    }
}
