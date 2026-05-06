using System.Text;

namespace ValkyrieJwt.Internal;

internal static class Base64Url
{
    public static string Encode(ReadOnlySpan<byte> bytes)
    {
        return Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    public static string EncodeString(string value)
    {
        return Encode(Encoding.UTF8.GetBytes(value));
    }

    public static byte[] Decode(string value)
    {
        string padded = value
            .Replace('-', '+')
            .Replace('_', '/');

        padded = padded.PadRight(padded.Length + ((4 - (padded.Length % 4)) % 4), '=');
        return Convert.FromBase64String(padded);
    }

    public static string DecodeString(string value)
    {
        return Encoding.UTF8.GetString(Decode(value));
    }
}
