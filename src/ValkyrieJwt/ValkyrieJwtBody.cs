using System.Text.Json.Serialization;

namespace ValkyrieJwt;

public class ValkyrieJwtBody
{
    [JsonPropertyName("iss")]
    public string Issuer { get; set; } = string.Empty;

    [JsonPropertyName("sub")]
    public string Subject { get; set; } = string.Empty;

    [JsonPropertyName("aud")]
    public string[] Audiences { get; set; } = Array.Empty<string>();

    [JsonPropertyName("exp")]
    public long ExpiresAtUnixTime { get; set; }

    [JsonPropertyName("nbf")]
    public long NotBeforeUnixTime { get; set; }

    [JsonPropertyName("iat")]
    public long IssuedAtUnixTime { get; set; }

    [JsonPropertyName("jti")]
    public string TokenId { get; set; } = string.Empty;

    [JsonPropertyName("tid")]
    public string TenantId { get; set; } = string.Empty;

    [JsonPropertyName("roles")]
    public string[] Roles { get; set; } = Array.Empty<string>();

    [JsonPropertyName("permissions")]
    public string[] Permissions { get; set; } = Array.Empty<string>();

    [JsonPropertyName("fp")]
    public string? FingerprintHash { get; set; }

    [JsonPropertyName("signature")]
    public string Signature { get; set; } = ValkyrieAlgorithms.Hs256;

    [JsonPropertyName("encryption")]
    public string Encryption { get; set; } = string.Empty;

    [JsonIgnore]
    public string? Fingerprint { get; set; }

    [JsonIgnore]
    public DateTimeOffset IssuedAt
    {
        get => DateTimeOffset.FromUnixTimeSeconds(IssuedAtUnixTime);
        set => IssuedAtUnixTime = value.ToUnixTimeSeconds();
    }

    [JsonIgnore]
    public DateTimeOffset NotBefore
    {
        get => DateTimeOffset.FromUnixTimeSeconds(NotBeforeUnixTime);
        set => NotBeforeUnixTime = value.ToUnixTimeSeconds();
    }

    [JsonIgnore]
    public DateTimeOffset ExpiresAt
    {
        get => DateTimeOffset.FromUnixTimeSeconds(ExpiresAtUnixTime);
        set => ExpiresAtUnixTime = value.ToUnixTimeSeconds();
    }
}
