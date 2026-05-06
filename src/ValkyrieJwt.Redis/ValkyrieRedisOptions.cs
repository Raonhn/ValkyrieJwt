namespace ValkyrieJwt;

public sealed class ValkyrieRedisOptions
{
    public string KeyPrefix { get; set; } = "valkyrie:jwt";

    public int Database { get; set; } = -1;

    public TimeSpan LockTimeout { get; set; } = TimeSpan.FromSeconds(10);

    public TimeSpan LockRetryDelay { get; set; } = TimeSpan.FromMilliseconds(25);

    public string AuditStreamName { get; set; } = "valkyrie:jwt:audit";

    internal string NormalizedPrefix => string.IsNullOrWhiteSpace(KeyPrefix)
        ? "valkyrie:jwt"
        : KeyPrefix.Trim().TrimEnd(':');
}
