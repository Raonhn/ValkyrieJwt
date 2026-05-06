namespace ValkyrieJwt.Internal;

internal static class UnixTime
{
    public static long ToSeconds(DateTimeOffset value)
    {
        return value.ToUnixTimeSeconds();
    }

    public static DateTimeOffset FromSeconds(long value)
    {
        return DateTimeOffset.FromUnixTimeSeconds(value);
    }
}
