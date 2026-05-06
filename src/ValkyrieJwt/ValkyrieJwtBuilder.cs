using Microsoft.Extensions.DependencyInjection;

namespace ValkyrieJwt;

public sealed class ValkyrieJwtBuilder
{
    internal ValkyrieJwtBuilder(IServiceCollection services)
    {
        Services = services;
    }

    public IServiceCollection Services { get; }
}
