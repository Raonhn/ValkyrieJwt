namespace ValkyrieJwt;

internal sealed class MongoIndexInitializer
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private int _created;

    public async ValueTask EnsureAsync(Func<CancellationToken, Task> createIndexes, CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _created) == 1)
        {
            return;
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_created == 1)
            {
                return;
            }

            await createIndexes(cancellationToken).ConfigureAwait(false);
            Volatile.Write(ref _created, 1);
        }
        finally
        {
            _gate.Release();
        }
    }
}
