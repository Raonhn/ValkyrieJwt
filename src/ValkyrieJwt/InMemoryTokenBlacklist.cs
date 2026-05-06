using System.Collections.Concurrent;

namespace ValkyrieJwt;

public sealed class InMemoryTokenBlacklist : ITokenBlacklist
{
    private readonly ConcurrentDictionary<string, BlacklistEntry> _entries = new(StringComparer.Ordinal);

    public ValueTask<bool> IsRevokedAsync(string tokenId, DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (!_entries.TryGetValue(tokenId, out BlacklistEntry? entry))
        {
            return ValueTask.FromResult(false);
        }

        if (entry.ExpiresAt <= now)
        {
            _entries.TryRemove(tokenId, out _);
            return ValueTask.FromResult(false);
        }

        return ValueTask.FromResult(true);
    }

    public ValueTask RevokeAsync(
        string tokenId,
        DateTimeOffset expiresAt,
        string reason,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _entries[tokenId] = new BlacklistEntry(expiresAt, reason);
        return ValueTask.CompletedTask;
    }

    private sealed record BlacklistEntry(DateTimeOffset ExpiresAt, string Reason);
}
