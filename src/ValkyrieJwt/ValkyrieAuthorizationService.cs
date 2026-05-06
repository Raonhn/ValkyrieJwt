namespace ValkyrieJwt;

public sealed class ValkyrieAuthorizationService
{
    public bool Authorize(ValkyrieValidationResult token, ValkyrieRequirement requirement)
    {
        if (!token.Succeeded)
        {
            return false;
        }

        if (requirement.TenantId is not null && token.TenantId != requirement.TenantId)
        {
            return false;
        }

        var roles = token.Roles.ToHashSet(StringComparer.Ordinal);
        var permissions = token.Permissions.ToHashSet(StringComparer.Ordinal);

        return MatchesAny(requirement.AnyRole, roles) &&
            MatchesAll(requirement.AllRoles, roles) &&
            MatchesAny(requirement.AnyPermission, permissions) &&
            MatchesAll(requirement.AllPermissions, permissions);
    }

    private static bool MatchesAny(IReadOnlyCollection<string> expected, HashSet<string> actual)
    {
        return expected.Count == 0 || expected.Any(actual.Contains);
    }

    private static bool MatchesAll(IReadOnlyCollection<string> expected, HashSet<string> actual)
    {
        return expected.Count == 0 || expected.All(actual.Contains);
    }
}
