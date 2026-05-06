using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using StackExchange.Redis;

namespace ValkyrieJwt;

public static class ValkyrieRedisBuilderExtensions
{
    public static ValkyrieJwtBuilder UseRedis(
        this ValkyrieJwtBuilder builder,
        Action<ValkyrieRedisOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        RegisterRedisStores(builder.Services, configure);
        return builder;
    }

    public static ValkyrieJwtBuilder UseRedis(
        this ValkyrieJwtBuilder builder,
        string configuration,
        Action<ValkyrieRedisOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        if (string.IsNullOrWhiteSpace(configuration))
        {
            throw new ArgumentException("Redis configuration cannot be empty.", nameof(configuration));
        }

        builder.Services.Replace(ServiceDescriptor.Singleton<IConnectionMultiplexer>(
            _ => ConnectionMultiplexer.Connect(configuration)));
        RegisterRedisStores(builder.Services, configure);
        return builder;
    }

    public static ValkyrieJwtBuilder UseRedis(
        this ValkyrieJwtBuilder builder,
        ConfigurationOptions configuration,
        Action<ValkyrieRedisOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(configuration);

        builder.Services.Replace(ServiceDescriptor.Singleton<IConnectionMultiplexer>(
            _ => ConnectionMultiplexer.Connect(configuration)));
        RegisterRedisStores(builder.Services, configure);
        return builder;
    }

    public static ValkyrieJwtBuilder UseRedis(
        this ValkyrieJwtBuilder builder,
        IConnectionMultiplexer connection,
        Action<ValkyrieRedisOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(connection);

        builder.Services.Replace(ServiceDescriptor.Singleton(connection));
        RegisterRedisStores(builder.Services, configure);
        return builder;
    }

    private static void RegisterRedisStores(IServiceCollection services, Action<ValkyrieRedisOptions>? configure)
    {
        var options = new ValkyrieRedisOptions();
        configure?.Invoke(options);

        services.Replace(ServiceDescriptor.Singleton(options));
        services.Replace(ServiceDescriptor.Singleton<ITenantSigningKeyStore, RedisTenantSigningKeyStore>());
        services.Replace(ServiceDescriptor.Singleton<IRefreshTokenStore, RedisRefreshTokenStore>());
        services.Replace(ServiceDescriptor.Singleton<ITokenBlacklist, RedisTokenBlacklist>());
        services.Replace(ServiceDescriptor.Singleton<IValkyrieAuditSink, RedisValkyrieAuditSink>());
    }
}
