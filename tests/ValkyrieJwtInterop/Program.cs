using System.Text.Json;
using ValkyrieJwt;

const string Issuer = "interop-issuer";
const string TenantId = "tenant-a";
const string Subject = "user-1";
const string Audience = "interop-api";
const string Fingerprint = "interop-device";
const string KeyId = "interop-key";
const string KeyMaterialBase64 = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QA==";

var jsonOptions = new JsonSerializerOptions(JsonSerializerDefaults.Web)
{
    WriteIndented = false
};

try
{
    if (args.Length < 1)
    {
        throw new ArgumentException("Usage: generate <signed|encrypted|signed-and-encrypted> OR validate <token>");
    }

    ValkyrieJwtService service = await CreateServiceAsync();

    switch (args[0])
    {
        case "generate":
            string mode = args.Length > 1 ? args[1] : "signed";
            Console.Write(JsonSerializer.Serialize(await GenerateAsync(service, mode), jsonOptions));
            break;

        case "validate":
            if (args.Length < 2)
            {
                throw new ArgumentException("Token argument is required.");
            }

            Console.Write(JsonSerializer.Serialize(await ValidateAsync(service, args[1]), jsonOptions));
            break;

        default:
            throw new ArgumentException($"Unknown command '{args[0]}'.");
    }
}
catch (Exception exception)
{
    Console.Error.WriteLine(exception.ToString());
    Environment.ExitCode = 1;
}

static async Task<ValkyrieJwtService> CreateServiceAsync()
{
    var keyStore = new InMemoryTenantSigningKeyStore();
    await keyStore.RotateAsync(TenantId, new ValkyrieKeyRotationRequest
    {
        KeyId = KeyId,
        Algorithm = ValkyrieAlgorithms.Hs256,
        KeyMaterial = Convert.FromBase64String(KeyMaterialBase64)
    });

    return new ValkyrieJwtService(
        new ValkyrieJwtOptions
        {
            Issuer = Issuer,
            AccessTokenLifetime = TimeSpan.FromMinutes(15),
            RefreshTokenLifetime = TimeSpan.FromDays(30),
            IssueRefreshTokens = true
        },
        keyStore: keyStore);
}

static async Task<GeneratedTokenDto> GenerateAsync(ValkyrieJwtService service, string mode)
{
    InteropJwtBody body = mode switch
    {
        "signed" => CreateBody(ValkyrieAlgorithms.Hs256, string.Empty, mode),
        "encrypted" => CreateBody(string.Empty, ValkyrieEncryptionAlgorithms.A256Gcm, mode),
        "signed-and-encrypted" => CreateBody(ValkyrieAlgorithms.Hs256, ValkyrieEncryptionAlgorithms.A256Gcm, mode),
        _ => throw new ArgumentException($"Unknown mode '{mode}'.")
    };

    ValkyrieTokenPair tokens = await service.GenerateAsync(TenantId, Subject, body);

    return new GeneratedTokenDto(
        mode,
        tokens.AccessToken,
        tokens.RefreshToken,
        tokens.KeyId,
        TenantId,
        Subject,
        Audience,
        Fingerprint,
        KeyId,
        KeyMaterialBase64);
}

static async Task<ValidationDto> ValidateAsync(ValkyrieJwtService service, string token)
{
    ValkyrieBodyValidationResult<InteropJwtBody> result = await service.ValidateAsync<InteropJwtBody>(
        token,
        new ValkyrieTokenValidationParameters
        {
            ExpectedTenantId = TenantId,
            ExpectedAudience = Audience,
            Fingerprint = Fingerprint
        });

    return new ValidationDto(
        result.Succeeded,
        result.FailureReason,
        result.Body?.TenantId,
        result.Body?.Subject,
        result.Body?.Email,
        result.Body?.Plan,
        result.Body?.Signature,
        result.Body?.Encryption,
        result.Validation?.KeyId);
}

static InteropJwtBody CreateBody(string signature, string encryption, string mode)
{
    return new InteropJwtBody
    {
        Audiences = new[] { Audience },
        Roles = new[] { "admin" },
        Permissions = new[] { "interop:read" },
        Fingerprint = Fingerprint,
        Signature = signature,
        Encryption = encryption,
        Email = "csharp@example.com",
        Plan = mode
    };
}

internal sealed class InteropJwtBody : ValkyrieJwtBody
{
    public string Email { get; set; } = string.Empty;

    public string Plan { get; set; } = string.Empty;
}

internal sealed record GeneratedTokenDto(
    string Mode,
    string AccessToken,
    string? RefreshToken,
    string KeyId,
    string TenantId,
    string Subject,
    string Audience,
    string Fingerprint,
    string FixedKeyId,
    string FixedKeyMaterialBase64);

internal sealed record ValidationDto(
    bool Succeeded,
    string? FailureReason,
    string? TenantId,
    string? Subject,
    string? Email,
    string? Plan,
    string? Signature,
    string? Encryption,
    string? KeyId);
