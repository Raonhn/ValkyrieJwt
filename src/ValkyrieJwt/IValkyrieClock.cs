namespace ValkyrieJwt;

public interface IValkyrieClock
{
    DateTimeOffset UtcNow { get; }
}

public sealed class SystemValkyrieClock : IValkyrieClock
{
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
}
