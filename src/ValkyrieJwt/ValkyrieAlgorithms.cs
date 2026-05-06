namespace ValkyrieJwt;

public static class ValkyrieAlgorithms
{
    public const string Hs256 = "HS256";
    public const string Hs384 = "HS384";
    public const string Hs512 = "HS512";

    public static bool IsSupported(string algorithm)
    {
        return algorithm is Hs256 or Hs384 or Hs512;
    }
}
