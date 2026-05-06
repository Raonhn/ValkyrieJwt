using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace ValkyrieJwt;

public static class ValkyrieJwtServiceCollectionExtensions
{
    public static ValkyrieJwtBuilder AddValkyrieJwt(
        this IServiceCollection services,
        string issuer,
        TimeSpan? accessTokenLifetime = null,
        TimeSpan? refreshTokenLifetime = null,
        TimeSpan? clockSkew = null,
        bool issueRefreshTokens = true,
        bool requireFingerprint = false,
        int refreshTokenBytes = 64,
        ValkyrieTokenProtection tokenProtection = ValkyrieTokenProtection.Signed,
        string? contentEncryptionAlgorithm = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        return services.AddValkyrieJwt(new ValkyrieJwtOptions
        {
            Issuer = issuer,
            AccessTokenLifetime = accessTokenLifetime ?? TimeSpan.FromMinutes(15),
            RefreshTokenLifetime = refreshTokenLifetime ?? TimeSpan.FromDays(30),
            ClockSkew = clockSkew ?? TimeSpan.FromMinutes(1),
            IssueRefreshTokens = issueRefreshTokens,
            RequireFingerprint = requireFingerprint,
            RefreshTokenBytes = refreshTokenBytes,
            TokenProtection = tokenProtection,
            ContentEncryptionAlgorithm = contentEncryptionAlgorithm ?? ValkyrieEncryptionAlgorithms.A256Gcm
        });
    }

    public static ValkyrieJwtBuilder AddValkyrieJwt(
        this IServiceCollection services,
        ValkyrieJwtOptions options)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();

        services.Replace(ServiceDescriptor.Singleton(options));
        services.TryAddSingleton<IValkyrieClock, SystemValkyrieClock>();
        services.TryAddSingleton<ITenantSigningKeyStore, InMemoryTenantSigningKeyStore>();
        services.TryAddSingleton<IRefreshTokenStore, InMemoryRefreshTokenStore>();
        services.TryAddSingleton<ITokenBlacklist, InMemoryTokenBlacklist>();
        services.TryAddSingleton<IValkyrieAuditSink, NullValkyrieAuditSink>();
        services.Replace(ServiceDescriptor.Singleton(provider => new ValkyrieJwtService(
            provider.GetRequiredService<ValkyrieJwtOptions>(),
            provider.GetRequiredService<ITenantSigningKeyStore>(),
            provider.GetRequiredService<IRefreshTokenStore>(),
            provider.GetRequiredService<ITokenBlacklist>(),
            provider.GetRequiredService<IValkyrieAuditSink>(),
            provider.GetRequiredService<IValkyrieClock>())));

        return new ValkyrieJwtBuilder(services);
    }
}
