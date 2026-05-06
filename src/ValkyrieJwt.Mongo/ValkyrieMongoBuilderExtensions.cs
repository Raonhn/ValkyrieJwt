using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using MongoDB.Driver;

namespace ValkyrieJwt;

public static class ValkyrieMongoBuilderExtensions
{
    public static ValkyrieJwtBuilder UseMongo(
        this ValkyrieJwtBuilder builder,
        Action<ValkyrieMongoOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        RegisterMongoStores(builder.Services, configure);
        return builder;
    }

    public static ValkyrieJwtBuilder UseMongo(
        this ValkyrieJwtBuilder builder,
        string databaseName,
        Action<ValkyrieMongoOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        if (string.IsNullOrWhiteSpace(databaseName))
        {
            throw new ArgumentException("Mongo database name cannot be empty.", nameof(databaseName));
        }

        RegisterMongoStores(builder.Services, options =>
        {
            options.DatabaseName = databaseName;
            configure?.Invoke(options);
        });
        return builder;
    }

    public static ValkyrieJwtBuilder UseMongo(
        this ValkyrieJwtBuilder builder,
        string connectionString,
        string databaseName,
        Action<ValkyrieMongoOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            throw new ArgumentException("Mongo connection string cannot be empty.", nameof(connectionString));
        }

        builder.Services.Replace(ServiceDescriptor.Singleton<IMongoClient>(_ => new MongoClient(connectionString)));
        return builder.UseMongo(databaseName, configure);
    }

    public static ValkyrieJwtBuilder UseMongo(
        this ValkyrieJwtBuilder builder,
        IMongoClient client,
        string databaseName = "valkyrie_jwt",
        Action<ValkyrieMongoOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(client);

        builder.Services.Replace(ServiceDescriptor.Singleton(client));
        return builder.UseMongo(databaseName, configure);
    }

    private static void RegisterMongoStores(IServiceCollection services, Action<ValkyrieMongoOptions>? configure)
    {
        var options = new ValkyrieMongoOptions();
        configure?.Invoke(options);

        services.Replace(ServiceDescriptor.Singleton(options));
        services.Replace(ServiceDescriptor.Singleton<ITenantSigningKeyStore, MongoTenantSigningKeyStore>());
        services.Replace(ServiceDescriptor.Singleton<IRefreshTokenStore, MongoRefreshTokenStore>());
        services.Replace(ServiceDescriptor.Singleton<ITokenBlacklist, MongoTokenBlacklist>());
        services.Replace(ServiceDescriptor.Singleton<IValkyrieAuditSink, MongoValkyrieAuditSink>());
    }
}
