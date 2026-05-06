namespace ValkyrieJwt;

public static class ValkyrieEncryptionAlgorithms
{
    public const string A256Gcm = "A256GCM";

    public static bool IsSupported(string algorithm)
    {
        return algorithm is A256Gcm;
    }
}
