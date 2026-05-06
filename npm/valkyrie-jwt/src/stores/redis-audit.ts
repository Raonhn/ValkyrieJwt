import type { ValkyrieAuditEvent, ValkyrieAuditSink, ValkyrieRedisStoreOptions } from '../types';

type RedisLike = Record<string, (...args: any[]) => Promise<any> | any>;

export class RedisValkyrieAuditSink implements ValkyrieAuditSink {
  private readonly redis: RedisLike;
  private readonly streamName: string;

  constructor(redis: unknown, options: ValkyrieRedisStoreOptions = {}) {
    this.redis = redis as RedisLike;
    this.streamName = options.auditStreamName ?? 'valkyrie:jwt:audit';
  }

  async write(auditEvent: ValkyrieAuditEvent): Promise<void> {
    const entry = {
      name: auditEvent.name,
      tenantId: auditEvent.tenantId ?? '',
      subject: auditEvent.subject ?? '',
      tokenId: auditEvent.tokenId ?? '',
      occurredAt: auditEvent.occurredAt.toISOString(),
      data: JSON.stringify(auditEvent.data ?? {})
    };

    await redisXAdd(this.redis, this.streamName, entry);
  }
}

async function redisXAdd(redis: RedisLike, streamName: string, entry: Record<string, string>): Promise<unknown> {
  if (typeof redis.xAdd === 'function') {
    return redis.xAdd(streamName, '*', entry);
  }

  if (typeof redis.xadd === 'function') {
    const args = Object.entries(entry).flatMap(([key, value]) => [key, String(value)]);
    return redis.xadd(streamName, '*', ...args);
  }

  return undefined;
}
