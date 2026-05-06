namespace ValkyrieJwt;

public sealed record ValkyrieRequirement
{
    public string? TenantId { get; init; }

    public IReadOnlyCollection<string> AnyRole { get; init; } = Array.Empty<string>();

    public IReadOnlyCollection<string> AllRoles { get; init; } = Array.Empty<string>();

    public IReadOnlyCollection<string> AnyPermission { get; init; } = Array.Empty<string>();

    public IReadOnlyCollection<string> AllPermissions { get; init; } = Array.Empty<string>();

    public static ValkyrieRequirement Role(string role)
    {
        return new ValkyrieRequirement { AnyRole = new[] { role } };
    }

    public static ValkyrieRequirement Permission(string permission)
    {
        return new ValkyrieRequirement { AnyPermission = new[] { permission } };
    }
}
