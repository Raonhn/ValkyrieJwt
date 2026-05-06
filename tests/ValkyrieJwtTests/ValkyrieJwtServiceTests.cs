using Microsoft.Extensions.DependencyInjection;

namespace ValkyrieJwt.Tests;

public sealed class ValkyrieJwtServiceTests
{
    [Fact]
    public async Task AddValkyrieJwt_RegistersSingletonServiceWithInMemoryStores()
    {
        var services = new Microsoft.Extensions.DependencyInjection.ServiceCollection();

        services.AddValkyrieJwt("tests");

        await using Microsoft.Extensions.DependencyInjection.ServiceProvider provider = services.BuildServiceProvider();
        ValkyrieJwtService first = provider.GetRequiredService<ValkyrieJwtService>();
        ValkyrieJwtService second = provider.GetRequiredService<ValkyrieJwtService>();

        ValkyrieTokenPair tokens = await first.GenerateAsync(new ValkyrieTokenRequest("tenant-a", "user-1"));
        ValkyrieValidationResult result = await second.ValidateAsync(tokens.AccessToken);

        Assert.Same(first, second);
        Assert.True(result.Succeeded, result.FailureReason);
    }

    [Fact]
    public void UseRedis_ReplacesStoresAndKeepsConnectionExplicit()
    {
        var services = new Microsoft.Extensions.DependencyInjection.ServiceCollection();

        services.AddValkyrieJwt("tests").UseRedis(options => options.KeyPrefix = "app:auth");

        AssertStore<ITenantSigningKeyStore, RedisTenantSigningKeyStore>(services);
        AssertStore<IRefreshTokenStore, RedisRefreshTokenStore>(services);
        AssertStore<ITokenBlacklist, RedisTokenBlacklist>(services);
        AssertStore<IValkyrieAuditSink, RedisValkyrieAuditSink>(services);

        Microsoft.Extensions.DependencyInjection.ServiceDescriptor optionsDescriptor =
            Assert.Single(services, descriptor => descriptor.ServiceType == typeof(ValkyrieRedisOptions));
        ValkyrieRedisOptions options = Assert.IsType<ValkyrieRedisOptions>(optionsDescriptor.ImplementationInstance);
        Assert.Equal("app:auth", options.KeyPrefix);
    }

    [Fact]
    public void UseMongo_ReplacesStoresAndStoresDatabaseName()
    {
        var services = new Microsoft.Extensions.DependencyInjection.ServiceCollection();

        services.AddValkyrieJwt("tests").UseMongo("minha_api_auth");

        AssertStore<ITenantSigningKeyStore, MongoTenantSigningKeyStore>(services);
        AssertStore<IRefreshTokenStore, MongoRefreshTokenStore>(services);
        AssertStore<ITokenBlacklist, MongoTokenBlacklist>(services);
        AssertStore<IValkyrieAuditSink, MongoValkyrieAuditSink>(services);

        Microsoft.Extensions.DependencyInjection.ServiceDescriptor optionsDescriptor =
            Assert.Single(services, descriptor => descriptor.ServiceType == typeof(ValkyrieMongoOptions));
        ValkyrieMongoOptions options = Assert.IsType<ValkyrieMongoOptions>(optionsDescriptor.ImplementationInstance);
        Assert.Equal("minha_api_auth", options.DatabaseName);
    }

    [Fact]
    public async Task Constructor_WithIssuerOnly_UsesDefaultOptions()
    {
        var service = new ValkyrieJwtService("minha-api");

        ValkyrieTokenPair tokens = await service.GenerateAsync(new ValkyrieTokenRequest("tenant-a", "user-1"));
        ValkyrieValidationResult result = await service.ValidateAsync(tokens.AccessToken);

        Assert.True(result.Succeeded, result.FailureReason);
        Assert.Equal("minha-api", Assert.Single(result.Claims["iss"]));
        Assert.NotNull(tokens.RefreshToken);
    }

    [Fact]
    public async Task Constructor_WithOverrides_AppliesOnlyChangedOptions()
    {
        var service = new ValkyrieJwtService(
            "minha-api",
            accessTokenLifetime: TimeSpan.FromMinutes(5),
            issueRefreshTokens: false,
            tokenProtection: ValkyrieTokenProtection.Encrypted);

        ValkyrieTokenPair tokens = await service.GenerateAsync(new ValkyrieTokenRequest("tenant-a", "user-1"));
        ValkyrieValidationResult result = await service.ValidateAsync(tokens.AccessToken);

        Assert.Equal(5, tokens.AccessToken.Split('.').Length);
        Assert.Null(tokens.RefreshToken);
        Assert.True(result.Succeeded, result.FailureReason);
    }

    [Fact]
    public async Task IssueAndValidateAsync_WithFingerprintAndRbac_ReturnsPrincipal()
    {
        var clock = new FakeClock();
        var audit = new InMemoryValkyrieAuditSink();
        var service = new ValkyrieJwtService(
            new ValkyrieJwtOptions
            {
                Issuer = "tests",
                RequireFingerprint = true
            },
            auditSink: audit,
            clock: clock);

        ValkyrieTokenPair tokens = await service.GenerateAsync(new ValkyrieTokenRequest("tenant-a", "user-1")
        {
            Audiences = new[] { "orders-api" },
            Roles = new[] { "admin" },
            Permissions = new[] { "orders:read", "orders:write" },
            Fingerprint = "device-cookie",
            Claims = new Dictionary<string, object?> { ["email"] = "dev@example.com" }
        });

        ValkyrieValidationResult result = await service.ValidateAsync(
            tokens.AccessToken,
            new ValkyrieTokenValidationParameters
            {
                ExpectedTenantId = "tenant-a",
                ExpectedAudience = "orders-api",
                Fingerprint = "device-cookie"
            });

        var authorization = new ValkyrieAuthorizationService();

        Assert.True(result.Succeeded, result.FailureReason);
        Assert.Equal("tenant-a", result.TenantId);
        Assert.Equal("user-1", result.Subject);
        Assert.Contains("admin", result.Roles);
        Assert.Contains("orders:write", result.Permissions);
        Assert.True(authorization.Authorize(result, new ValkyrieRequirement
        {
            TenantId = "tenant-a",
            AllRoles = new[] { "admin" },
            AllPermissions = new[] { "orders:read" }
        }));
        Assert.Contains(audit.Events, item => item.Name == ValkyrieAuditEventNames.TokenIssued);
        Assert.Contains(audit.Events, item => item.Name == ValkyrieAuditEventNames.TokenValidated);
    }

    [Fact]
    public async Task ValidateAsync_WithWrongFingerprint_RejectsToken()
    {
        var service = new ValkyrieJwtService(new ValkyrieJwtOptions { Issuer = "tests" });
        ValkyrieTokenPair tokens = await service.GenerateAsync(new ValkyrieTokenRequest("tenant-a", "user-1")
        {
            Fingerprint = "expected"
        });

        ValkyrieValidationResult result = await service.ValidateAsync(
            tokens.AccessToken,
            new ValkyrieTokenValidationParameters { Fingerprint = "stolen" });

        Assert.False(result.Succeeded);
        Assert.Equal("Token fingerprint does not match.", result.FailureReason);
    }

    [Fact]
    public async Task RevokeAccessTokenAsync_AddsTokenToBlacklist()
    {
        var service = new ValkyrieJwtService(new ValkyrieJwtOptions { Issuer = "tests" });
        ValkyrieTokenPair tokens = await service.GenerateAsync(new ValkyrieTokenRequest("tenant-a", "user-1"));

        ValkyrieValidationResult revocation = await service.RevokeAccessTokenAsync(tokens.AccessToken);
        ValkyrieValidationResult validation = await service.ValidateAsync(tokens.AccessToken);

        Assert.True(revocation.Succeeded, revocation.FailureReason);
        Assert.False(validation.Succeeded);
        Assert.Equal("Token was revoked.", validation.FailureReason);
    }

    [Fact]
    public async Task RefreshAsync_RotatesTokenAndRevokesFamilyOnReplay()
    {
        var service = new ValkyrieJwtService(new ValkyrieJwtOptions { Issuer = "tests" });
        ValkyrieTokenPair original = await service.GenerateAsync(new ValkyrieTokenRequest("tenant-a", "user-1")
        {
            Fingerprint = "browser"
        });

        ValkyrieRefreshResult rotated = await service.RefreshAsync(original.RefreshToken!, "browser");
        ValkyrieRefreshResult replay = await service.RefreshAsync(original.RefreshToken!, "browser");
        ValkyrieRefreshResult rotatedAfterReplay = await service.RefreshAsync(rotated.Tokens!.RefreshToken!, "browser");

        Assert.True(rotated.Succeeded, rotated.FailureReason);
        Assert.NotEqual(original.RefreshTokenId, rotated.Tokens!.RefreshTokenId);
        Assert.False(replay.Succeeded);
        Assert.Equal("Refresh token replay detected; token family revoked.", replay.FailureReason);
        Assert.False(rotatedAfterReplay.Succeeded);
        Assert.Equal("Refresh token was revoked.", rotatedAfterReplay.FailureReason);
    }

    [Fact]
    public async Task RotateSigningKeyAsync_IssuesNewKidButKeepsOldTokensValid()
    {
        var service = new ValkyrieJwtService(new ValkyrieJwtOptions { Issuer = "tests" });
        ValkyrieTokenPair beforeRotation = await service.GenerateAsync(new ValkyrieTokenRequest("tenant-a", "user-1"));

        ValkyrieSigningKey rotatedKey = await service.RotateSigningKeyAsync("tenant-a");
        ValkyrieTokenPair afterRotation = await service.GenerateAsync(new ValkyrieTokenRequest("tenant-a", "user-2"));

        ValkyrieValidationResult firstValidation = await service.ValidateAsync(beforeRotation.AccessToken);
        ValkyrieValidationResult secondValidation = await service.ValidateAsync(afterRotation.AccessToken);

        Assert.NotEqual(beforeRotation.KeyId, afterRotation.KeyId);
        Assert.Equal(rotatedKey.KeyId, afterRotation.KeyId);
        Assert.True(firstValidation.Succeeded, firstValidation.FailureReason);
        Assert.True(secondValidation.Succeeded, secondValidation.FailureReason);
    }

    [Fact]
    public async Task ValidateAsync_WithTenantMismatch_RejectsToken()
    {
        var service = new ValkyrieJwtService(new ValkyrieJwtOptions { Issuer = "tests" });
        ValkyrieTokenPair tokens = await service.GenerateAsync(new ValkyrieTokenRequest("tenant-a", "user-1"));

        ValkyrieValidationResult result = await service.ValidateAsync(
            tokens.AccessToken,
            new ValkyrieTokenValidationParameters { ExpectedTenantId = "tenant-b" });

        Assert.False(result.Succeeded);
        Assert.Equal("Token tenant does not match the expected tenant.", result.FailureReason);
    }

    [Fact]
    public async Task GenerateAsync_WithEncryptedProtection_CreatesCompactJweAndValidates()
    {
        var service = new ValkyrieJwtService(new ValkyrieJwtOptions
        {
            Issuer = "tests",
            TokenProtection = ValkyrieTokenProtection.Encrypted
        });

        ValkyrieTokenPair tokens = await service.GenerateAsync(new ValkyrieTokenRequest("tenant-a", "user-1")
        {
            Audiences = new[] { "billing-api" },
            Claims = new Dictionary<string, object?> { ["document"] = "sensitive-value" }
        });

        string[] parts = tokens.AccessToken.Split('.');
        ValkyrieValidationResult result = await service.ValidateAsync(
            tokens.AccessToken,
            new ValkyrieTokenValidationParameters
            {
                ExpectedTenantId = "tenant-a",
                ExpectedAudience = "billing-api"
            });

        Assert.Equal(5, parts.Length);
        Assert.Equal(string.Empty, parts[1]);
        Assert.DoesNotContain("sensitive-value", tokens.AccessToken);
        Assert.True(result.Succeeded, result.FailureReason);
        Assert.Equal("sensitive-value", Assert.Single(result.Claims["document"]));
    }

    [Fact]
    public async Task GenerateAsync_WithSignedAndEncryptedProtection_RefreshesEncryptedTokens()
    {
        var service = new ValkyrieJwtService(new ValkyrieJwtOptions
        {
            Issuer = "tests",
            TokenProtection = ValkyrieTokenProtection.SignedAndEncrypted,
            RequireFingerprint = true
        });

        ValkyrieTokenPair tokens = await service.GenerateAsync(new ValkyrieTokenRequest("tenant-a", "user-1")
        {
            Roles = new[] { "admin" },
            Fingerprint = "browser"
        });

        ValkyrieValidationResult validation = await service.ValidateAsync(
            tokens.AccessToken,
            new ValkyrieTokenValidationParameters { Fingerprint = "browser" });
        ValkyrieRefreshResult refreshed = await service.RefreshAsync(tokens.RefreshToken!, "browser");

        Assert.Equal(5, tokens.AccessToken.Split('.').Length);
        Assert.True(validation.Succeeded, validation.FailureReason);
        Assert.Contains("admin", validation.Roles);
        Assert.True(refreshed.Succeeded, refreshed.FailureReason);
        Assert.Equal(5, refreshed.Tokens!.AccessToken.Split('.').Length);
        Assert.NotEqual(tokens.RefreshToken, refreshed.Tokens.RefreshToken);
    }

    [Fact]
    public async Task GenerateAsync_WithStandardBody_UsesBodyProtectionAndReturnsTypedBody()
    {
        var service = new ValkyrieJwtService(new ValkyrieJwtOptions { Issuer = "tests" });
        var body = new ValkyrieJwtBody
        {
            Audiences = new[] { "orders-api" },
            Roles = new[] { "admin" },
            Permissions = new[] { "orders:write" },
            Signature = ValkyrieAlgorithms.Hs512
        };

        ValkyrieTokenPair tokens = await service.GenerateAsync("tenant-a", "user-1", body);
        ValkyrieBodyValidationResult<ValkyrieJwtBody> result = await service.ValidateAsync<ValkyrieJwtBody>(
            tokens.AccessToken,
            new ValkyrieTokenValidationParameters
            {
                ExpectedTenantId = "tenant-a",
                ExpectedAudience = "orders-api"
            });

        Assert.True(result.Succeeded, result.FailureReason);
        Assert.NotNull(result.Body);
        Assert.Equal("tenant-a", result.Body.TenantId);
        Assert.Equal("user-1", result.Body.Subject);
        Assert.Equal(ValkyrieAlgorithms.Hs512, result.Body.Signature);
        Assert.Equal(string.Empty, result.Body.Encryption);
        Assert.Contains("orders:write", result.Body.Permissions);
    }

    [Fact]
    public async Task GenerateAsync_WithDerivedEncryptedBody_DecryptsToDerivedBody()
    {
        var service = new ValkyrieJwtService(new ValkyrieJwtOptions { Issuer = "tests" });
        var body = new BillingJwtBody
        {
            Audiences = new[] { "billing-api" },
            Signature = string.Empty,
            Encryption = ValkyrieEncryptionAlgorithms.A256Gcm,
            Document = "sensitive-document",
            AccessLevel = 7
        };

        ValkyrieTokenPair tokens = await service.GenerateAsync("tenant-a", "user-1", body);
        ValkyrieBodyValidationResult<BillingJwtBody> validation = await service.ValidateAsync<BillingJwtBody>(
            tokens.AccessToken,
            new ValkyrieTokenValidationParameters { ExpectedTenantId = "tenant-a" });
        BillingJwtBody decrypted = await service.DecryptBodyAsync<BillingJwtBody>(tokens.AccessToken);

        Assert.Equal(5, tokens.AccessToken.Split('.').Length);
        Assert.DoesNotContain("sensitive-document", tokens.AccessToken);
        Assert.True(validation.Succeeded, validation.FailureReason);
        Assert.Equal("sensitive-document", validation.Body!.Document);
        Assert.Equal(7, validation.Body.AccessLevel);
        Assert.Equal("sensitive-document", decrypted.Document);
        Assert.Equal(ValkyrieEncryptionAlgorithms.A256Gcm, decrypted.Encryption);
        Assert.Equal(string.Empty, decrypted.Signature);
    }

    [Fact]
    public async Task DecryptBodyAsync_WithProvidedKeyMaterial_ReturnsDerivedBody()
    {
        var keyMaterial = new byte[64];
        Array.Fill<byte>(keyMaterial, 42);

        var keyStore = new InMemoryTenantSigningKeyStore();
        await keyStore.RotateAsync("tenant-a", new ValkyrieKeyRotationRequest
        {
            KeyId = "external-key",
            KeyMaterial = keyMaterial
        });

        var service = new ValkyrieJwtService(
            new ValkyrieJwtOptions { Issuer = "tests" },
            keyStore: keyStore);
        var body = new BillingJwtBody
        {
            Signature = string.Empty,
            Encryption = ValkyrieEncryptionAlgorithms.A256Gcm,
            Document = "external-key-document"
        };

        ValkyrieTokenPair tokens = await service.GenerateAsync("tenant-a", "user-1", body);
        BillingJwtBody decrypted = await service.DecryptBodyAsync<BillingJwtBody>(
            tokens.AccessToken,
            keyMaterial,
            "tenant-a",
            "external-key");

        Assert.Equal("external-key-document", decrypted.Document);
    }

    private sealed class FakeClock : IValkyrieClock
    {
        public DateTimeOffset UtcNow { get; set; } = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);
    }

    private sealed class BillingJwtBody : ValkyrieJwtBody
    {
        public string Document { get; set; } = string.Empty;

        public int AccessLevel { get; set; }
    }

    private static void AssertStore<TService, TImplementation>(
        Microsoft.Extensions.DependencyInjection.IServiceCollection services)
    {
        Assert.Contains(
            services,
            descriptor => descriptor.ServiceType == typeof(TService) &&
                descriptor.ImplementationType == typeof(TImplementation));
    }
}
