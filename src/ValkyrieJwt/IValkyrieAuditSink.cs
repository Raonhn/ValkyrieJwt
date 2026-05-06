namespace ValkyrieJwt;

public interface IValkyrieAuditSink
{
    ValueTask WriteAsync(ValkyrieAuditEvent auditEvent, CancellationToken cancellationToken = default);
}

public sealed class NullValkyrieAuditSink : IValkyrieAuditSink
{
    public ValueTask WriteAsync(ValkyrieAuditEvent auditEvent, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.CompletedTask;
    }
}

public sealed class InMemoryValkyrieAuditSink : IValkyrieAuditSink
{
    private readonly List<ValkyrieAuditEvent> _events = new();
    private readonly object _gate = new();

    public IReadOnlyCollection<ValkyrieAuditEvent> Events
    {
        get
        {
            lock (_gate)
            {
                return _events.ToArray();
            }
        }
    }

    public ValueTask WriteAsync(ValkyrieAuditEvent auditEvent, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        lock (_gate)
        {
            _events.Add(auditEvent);
        }

        return ValueTask.CompletedTask;
    }
}
