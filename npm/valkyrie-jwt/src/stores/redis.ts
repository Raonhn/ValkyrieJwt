import { randomBytes, randomUUID } from 'node:crypto';
import { RedisValkyrieAuditSink } from './redis-audit';
import { SystemValkyrieClock } from '../clock';
import { ValkyrieAlgorithms } from '../constants';
import { isSupportedAlgorithm, ValkyrieSigningKey } from '../signing-key';
import type {
  RefreshTokenRecord,
  RefreshTokenStore,
  TenantSigningKeyStore,
  TokenBlacklist,
  ValkyrieClock,
  ValkyrieKeyRotationRequest,
  ValkyrieRedisStoreOptions,
  ValkyrieStores
} from '../types';
import { refreshDocumentToRecord, refreshRecordToDocument } from './memory';
import { validateTenant } from '../utils';

type RedisLike = Record<string, (...args: any[]) => Promise<any> | any>;

export class RedisTenantSigningKeyStore implements TenantSigningKeyStore {
  private readonly redis: RedisLike;
  private readonly clock: ValkyrieClock;
  private readonly prefix: string;

  constructor(redis: unknown, options: ValkyrieRedisStoreOptions = {}) {
    this.redis = redis as RedisLike;
    this.clock = options.clock ?? new SystemValkyrieClock();
    this.prefix = normalizedPrefix(options.keyPrefix ?? 'valkyrie:jwt');
  }

  async getActiveKey(tenantId: string): Promise<ValkyrieSigningKey> {
    validateTenant(tenantId);
    const keys = await this.readKeys(tenantId);
    const now = this.clock.utcNow();
    const active = keys
      .map(redisKeyDocumentToKey)
      .filter((key) => key.isActive && (!key.retiresAt || key.retiresAt > now))
      .sort((left, right) => right.createdAt.getTime() - left.createdAt.getTime())[0];

    return active ?? this.rotate(tenantId);
  }

  async findKey(tenantId: string, keyId: string): Promise<ValkyrieSigningKey | null> {
    validateTenant(tenantId);
    const keys = await this.readKeys(tenantId);
    const document = keys.find((key) => key.keyId === keyId);
    return document ? redisKeyDocumentToKey(document) : null;
  }

  async rotate(tenantId: string, request: ValkyrieKeyRotationRequest = {}): Promise<ValkyrieSigningKey> {
    validateTenant(tenantId);
    const algorithm = request.algorithm ?? ValkyrieAlgorithms.Hs256;
    if (!isSupportedAlgorithm(algorithm)) {
      throw new Error(`Algorithm '${algorithm}' is not supported.`);
    }

    const keys: Array<Record<string, unknown>> = (await this.readKeys(tenantId))
      .map((key) => ({ ...key, isActive: false }));
    const signingKey = new ValkyrieSigningKey({
      tenantId,
      keyId: request.keyId ?? `vk_${randomUUID().replaceAll('-', '')}`,
      algorithm,
      keyMaterial: request.keyMaterial ?? randomBytes(64),
      createdAt: this.clock.utcNow(),
      retiresAt: request.retiresAt ?? null,
      isActive: true
    });

    keys.push(keyToRedisDocument(signingKey));
    await redisSet(this.redis, this.tenantKeysKey(tenantId), JSON.stringify(keys));
    return signingKey;
  }

  private async readKeys(tenantId: string): Promise<Array<Record<string, any>>> {
    const value = await redisGet(this.redis, this.tenantKeysKey(tenantId));
    return value ? JSON.parse(String(value)) : [];
  }

  private tenantKeysKey(tenantId: string): string {
    return `${this.prefix}:keys:${tenantId}`;
  }
}

export class RedisRefreshTokenStore implements RefreshTokenStore {
  private readonly redis: RedisLike;
  private readonly prefix: string;

  constructor(redis: unknown, options: ValkyrieRedisStoreOptions = {}) {
    this.redis = redis as RedisLike;
    this.prefix = normalizedPrefix(options.keyPrefix ?? 'valkyrie:jwt');
  }

  async store(record: RefreshTokenRecord): Promise<void> {
    await this.storeDocument(refreshRecordToDocument(record));
  }

  async findByHash(tokenHash: string): Promise<RefreshTokenRecord | null> {
    const document = await this.findDocumentByHash(tokenHash);
    return document ? refreshDocumentToRecord(document) : null;
  }

  async markConsumed(
    refreshTokenId: string,
    consumedAt: Date,
    replacementRefreshTokenId: string
  ): Promise<RefreshTokenRecord | null> {
    const document = await this.findDocumentById(refreshTokenId);
    if (!document) {
      return null;
    }

    const updated = {
      ...document,
      consumedAt: new Date(consumedAt).toISOString(),
      replacedByRefreshTokenId: replacementRefreshTokenId
    };

    await this.storeDocument(updated);
    return refreshDocumentToRecord(updated);
  }

  async revoke(refreshTokenId: string, revokedAt: Date, reason: string): Promise<void> {
    const document = await this.findDocumentById(refreshTokenId);
    if (!document) {
      return;
    }

    await this.storeDocument({
      ...document,
      revokedAt: new Date(revokedAt).toISOString(),
      revocationReason: reason
    });
  }

  async revokeFamily(tenantId: string, familyId: string, revokedAt: Date, reason: string): Promise<void> {
    const ids = await redisSMembers(this.redis, this.refreshFamilyKey(tenantId, familyId));
    for (const refreshTokenId of ids) {
      const document = await this.findDocumentById(refreshTokenId);
      if (document && !document.revokedAt) {
        await this.storeDocument({
          ...document,
          revokedAt: new Date(revokedAt).toISOString(),
          revocationReason: reason
        });
      }
    }
  }

  private async findDocumentById(refreshTokenId: string): Promise<Record<string, any> | null> {
    const hash = await redisGet(this.redis, this.refreshHashByIdKey(refreshTokenId));
    return hash ? this.findDocumentByHash(String(hash)) : null;
  }

  private async findDocumentByHash(tokenHash: string): Promise<Record<string, any> | null> {
    const value = await redisGet(this.redis, this.refreshByHashKey(tokenHash));
    return value ? JSON.parse(String(value)) : null;
  }

  private async storeDocument(document: Record<string, any>): Promise<void> {
    const ttlSeconds = Math.ceil((new Date(document.expiresAt).getTime() - Date.now()) / 1000);
    if (ttlSeconds <= 0) {
      return;
    }

    await redisSet(this.redis, this.refreshByHashKey(document.tokenHash), JSON.stringify(document), ttlSeconds);
    await redisSet(this.redis, this.refreshHashByIdKey(document.refreshTokenId), document.tokenHash, ttlSeconds);
    await redisSAdd(this.redis, this.refreshFamilyKey(document.tenantId, document.familyId), document.refreshTokenId);
    await redisExpire(this.redis, this.refreshFamilyKey(document.tenantId, document.familyId), ttlSeconds);
  }

  private refreshByHashKey(tokenHash: string): string {
    return `${this.prefix}:refresh:hash:${tokenHash}`;
  }

  private refreshHashByIdKey(refreshTokenId: string): string {
    return `${this.prefix}:refresh:id:${refreshTokenId}`;
  }

  private refreshFamilyKey(tenantId: string, familyId: string): string {
    return `${this.prefix}:refresh:family:${tenantId}:${familyId}`;
  }
}

export class RedisTokenBlacklist implements TokenBlacklist {
  private readonly redis: RedisLike;
  private readonly prefix: string;

  constructor(redis: unknown, options: ValkyrieRedisStoreOptions = {}) {
    this.redis = redis as RedisLike;
    this.prefix = normalizedPrefix(options.keyPrefix ?? 'valkyrie:jwt');
  }

  async isRevoked(tokenId: string): Promise<boolean> {
    return redisExists(this.redis, this.blacklistKey(tokenId));
  }

  async revoke(tokenId: string, expiresAt: Date, reason = 'Revoked'): Promise<void> {
    const ttlSeconds = Math.ceil((new Date(expiresAt).getTime() - Date.now()) / 1000);
    if (ttlSeconds > 0) {
      await redisSet(this.redis, this.blacklistKey(tokenId), reason, ttlSeconds);
    }
  }

  private blacklistKey(tokenId: string): string {
    return `${this.prefix}:blacklist:${tokenId}`;
  }
}

export function createRedisStores(redis: unknown, options: ValkyrieRedisStoreOptions = {}): Required<ValkyrieStores> {
  return {
    keyStore: new RedisTenantSigningKeyStore(redis, options),
    refreshTokenStore: new RedisRefreshTokenStore(redis, options),
    blacklist: new RedisTokenBlacklist(redis, options),
    auditSink: new RedisValkyrieAuditSink(redis, options)
  };
}

export function keyToRedisDocument(key: ValkyrieSigningKey): Record<string, unknown> {
  return {
    tenantId: key.tenantId,
    keyId: key.keyId,
    algorithm: key.algorithm,
    keyMaterial: key.exportKeyMaterial().toString('base64'),
    createdAt: key.createdAt.toISOString(),
    retiresAt: key.retiresAt?.toISOString() ?? null,
    isActive: key.isActive
  };
}

export function redisKeyDocumentToKey(document: Record<string, any>): ValkyrieSigningKey {
  return new ValkyrieSigningKey({
    tenantId: document.tenantId,
    keyId: document.keyId,
    algorithm: document.algorithm,
    keyMaterial: Buffer.from(document.keyMaterial, 'base64'),
    createdAt: document.createdAt,
    retiresAt: document.retiresAt,
    isActive: document.isActive
  });
}

export function normalizedPrefix(prefix: string): string {
  return String(prefix || 'valkyrie:jwt').replace(/:+$/u, '');
}

export async function redisGet(redis: RedisLike, key: string): Promise<unknown> {
  if (typeof redis.get === 'function') {
    return redis.get(key);
  }

  throw new Error('Redis client must expose get(key).');
}

export async function redisSet(redis: RedisLike, key: string, value: unknown, ttlSeconds?: number): Promise<unknown> {
  if (typeof redis.set !== 'function') {
    throw new Error('Redis client must expose set(key, value).');
  }

  if (!ttlSeconds) {
    return redis.set(key, value);
  }

  try {
    return await redis.set(key, value, { EX: ttlSeconds });
  } catch {
    return redis.set(key, value, 'EX', ttlSeconds);
  }
}

export async function redisSAdd(redis: RedisLike, key: string, value: string): Promise<unknown> {
  if (typeof redis.sAdd === 'function') {
    return redis.sAdd(key, value);
  }

  if (typeof redis.sadd === 'function') {
    return redis.sadd(key, value);
  }

  throw new Error('Redis client must expose sAdd(key, value) or sadd(key, value).');
}

export async function redisSMembers(redis: RedisLike, key: string): Promise<string[]> {
  if (typeof redis.sMembers === 'function') {
    return redis.sMembers(key);
  }

  if (typeof redis.smembers === 'function') {
    return redis.smembers(key);
  }

  throw new Error('Redis client must expose sMembers(key) or smembers(key).');
}

export async function redisExpire(redis: RedisLike, key: string, ttlSeconds: number): Promise<unknown> {
  if (typeof redis.expire === 'function') {
    return redis.expire(key, ttlSeconds);
  }

  throw new Error('Redis client must expose expire(key, seconds).');
}

export async function redisExists(redis: RedisLike, key: string): Promise<boolean> {
  if (typeof redis.exists !== 'function') {
    throw new Error('Redis client must expose exists(key).');
  }

  const result = await redis.exists(key);
  return typeof result === 'number' ? result > 0 : Boolean(result);
}
