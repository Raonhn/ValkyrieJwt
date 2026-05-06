namespace ValkyrieJwt;

public sealed class InMemoryRefreshTokenStore : IRefreshTokenStore
{
    private readonly Dictionary<string, RefreshTokenRecord> _recordsByHash = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _hashById = new(StringComparer.Ordinal);
    private readonly object _gate = new();

    public ValueTask StoreAsync(RefreshTokenRecord record, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        lock (_gate)
        {
            _recordsByHash[record.TokenHash] = record;
            _hashById[record.RefreshTokenId] = record.TokenHash;
        }

        return ValueTask.CompletedTask;
    }

    public ValueTask<RefreshTokenRecord?> FindByHashAsync(string tokenHash, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        lock (_gate)
        {
            _recordsByHash.TryGetValue(tokenHash, out RefreshTokenRecord? record);
            return ValueTask.FromResult(record);
        }
    }

    public ValueTask<RefreshTokenRecord?> MarkConsumedAsync(
        string refreshTokenId,
        DateTimeOffset consumedAt,
        string replacementRefreshTokenId,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        lock (_gate)
        {
            if (!_hashById.TryGetValue(refreshTokenId, out string? hash) ||
                !_recordsByHash.TryGetValue(hash, out RefreshTokenRecord? record))
            {
                return ValueTask.FromResult<RefreshTokenRecord?>(null);
            }

            var updated = record with
            {
                ConsumedAt = consumedAt,
                ReplacedByRefreshTokenId = replacementRefreshTokenId
            };

            _recordsByHash[hash] = updated;
            return ValueTask.FromResult<RefreshTokenRecord?>(updated);
        }
    }

    public ValueTask RevokeAsync(
        string refreshTokenId,
        DateTimeOffset revokedAt,
        string reason,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        lock (_gate)
        {
            if (_hashById.TryGetValue(refreshTokenId, out string? hash) &&
                _recordsByHash.TryGetValue(hash, out RefreshTokenRecord? record))
            {
                _recordsByHash[hash] = record with
                {
                    RevokedAt = revokedAt,
                    RevocationReason = reason
                };
            }
        }

        return ValueTask.CompletedTask;
    }

    public ValueTask RevokeFamilyAsync(
        string tenantId,
        string familyId,
        DateTimeOffset revokedAt,
        string reason,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        lock (_gate)
        {
            foreach ((string hash, RefreshTokenRecord record) in _recordsByHash.ToArray())
            {
                if (record.TenantId == tenantId && record.FamilyId == familyId && record.RevokedAt is null)
                {
                    _recordsByHash[hash] = record with
                    {
                        RevokedAt = revokedAt,
                        RevocationReason = reason
                    };
                }
            }
        }

        return ValueTask.CompletedTask;
    }
}
