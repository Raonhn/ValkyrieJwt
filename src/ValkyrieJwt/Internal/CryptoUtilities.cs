using System.Security.Cryptography;
using System.Text;
using ValkyrieJwt;

namespace ValkyrieJwt.Internal;

internal static class CryptoUtilities
{
    public static string CreateRandomToken(int bytes)
    {
        var buffer = new byte[bytes];
        RandomNumberGenerator.Fill(buffer);
        return Base64Url.Encode(buffer);
    }

    public static byte[] CreateRandomKey(int bytes = 64)
    {
        var buffer = new byte[bytes];
        RandomNumberGenerator.Fill(buffer);
        return buffer;
    }

    public static string Sha256Base64Url(string value)
    {
        using var sha256 = SHA256.Create();
        return Base64Url.Encode(sha256.ComputeHash(Encoding.UTF8.GetBytes(value)));
    }

    public static AesGcmEncryptionResult EncryptA256Gcm(
        ReadOnlySpan<byte> plaintext,
        ValkyrieSigningKey key,
        ReadOnlySpan<byte> associatedData)
    {
        byte[] nonce = new byte[12];
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[16];
        byte[] encryptionKey = DeriveA256GcmKey(key);

        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(encryptionKey, tag.Length);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);

        return new AesGcmEncryptionResult(nonce, ciphertext, tag);
    }

    public static byte[] DecryptA256Gcm(
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ValkyrieSigningKey key,
        ReadOnlySpan<byte> associatedData)
    {
        byte[] plaintext = new byte[ciphertext.Length];
        byte[] encryptionKey = DeriveA256GcmKey(key);

        using var aes = new AesGcm(encryptionKey, tag.Length);
        aes.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
        return plaintext;
    }

    public static byte[] Sign(ReadOnlySpan<byte> data, ValkyrieSigningKey key)
    {
        using HMAC hmac = key.Algorithm switch
        {
            ValkyrieAlgorithms.Hs256 => new HMACSHA256(key.KeyMaterial),
            ValkyrieAlgorithms.Hs384 => new HMACSHA384(key.KeyMaterial),
            ValkyrieAlgorithms.Hs512 => new HMACSHA512(key.KeyMaterial),
            _ => throw new NotSupportedException($"Unsupported JWT algorithm '{key.Algorithm}'.")
        };

        return hmac.ComputeHash(data.ToArray());
    }

    public static bool FixedEquals(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        return left.Length == right.Length && CryptographicOperations.FixedTimeEquals(left, right);
    }

    private static byte[] DeriveA256GcmKey(ValkyrieSigningKey key)
    {
        byte[] purpose = Encoding.UTF8.GetBytes($"ValkyrieJwt:{key.TenantId}:{key.KeyId}:A256GCM");
        byte[] input = new byte[key.KeyMaterial.Length + purpose.Length];

        Buffer.BlockCopy(key.KeyMaterial, 0, input, 0, key.KeyMaterial.Length);
        Buffer.BlockCopy(purpose, 0, input, key.KeyMaterial.Length, purpose.Length);

        using var sha256 = SHA256.Create();
        return sha256.ComputeHash(input);
    }

    public sealed record AesGcmEncryptionResult(byte[] Nonce, byte[] Ciphertext, byte[] Tag);
}
