import { randomBytes, randomUUID } from 'node:crypto';
import { MongoValkyrieAuditSink } from './mongo-audit';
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
  ValkyrieMongoStoreOptions,
  ValkyrieStores
} from '../types';
import { refreshDocumentToRecord, refreshRecordToDocument } from './memory';
import { validateTenant } from '../utils';

type MongoCollection = Record<string, (...args: any[]) => Promise<any> | any>;
type MongoDbLike = { collection(name: string): MongoCollection };

export class MongoTenantSigningKeyStore implements TenantSigningKeyStore {
  private readonly collection: MongoCollection;
  private readonly clock: ValkyrieClock;

  constructor(db: MongoDbLike, options: ValkyrieMongoStoreOptions = {}) {
    this.collection = db.collection(options.signingKeysCollectionName ?? 'valkyrie_signing_keys');
    this.clock = options.clock ?? new SystemValkyrieClock();
  }

  async getActiveKey(tenantId: string): Promise<ValkyrieSigningKey> {
    validateTenant(tenantId);
    const document = await this.collection.findOne({
      tenantId,
      isActive: true,
      $or: [
        { retiresAt: null },
        { retiresAt: { $gt: this.clock.utcNow() } }
      ]
    }, {
      sort: { createdAt: -1 }
    });

    return document ? mongoKeyDocumentToKey(document) : this.rotate(tenantId);
  }

  async findKey(tenantId: string, keyId: string): Promise<ValkyrieSigningKey | null> {
    validateTenant(tenantId);
    const document = await this.collection.findOne({ tenantId, keyId });
    return document ? mongoKeyDocumentToKey(document) : null;
  }

  async rotate(tenantId: string, request: ValkyrieKeyRotationRequest = {}): Promise<ValkyrieSigningKey> {
    validateTenant(tenantId);
    const algorithm = request.algorithm ?? ValkyrieAlgorithms.Hs256;
    if (!isSupportedAlgorithm(algorithm)) {
      throw new Error(`Algorithm '${algorithm}' is not supported.`);
    }

    await this.collection.updateMany({ tenantId, isActive: true }, { $set: { isActive: false } });

    const signingKey = new ValkyrieSigningKey({
      tenantId,
      keyId: request.keyId ?? `vk_${randomUUID().replaceAll('-', '')}`,
      algorithm,
      keyMaterial: request.keyMaterial ?? randomBytes(64),
      createdAt: this.clock.utcNow(),
      retiresAt: request.retiresAt ?? null,
      isActive: true
    });

    await this.collection.insertOne(keyToMongoDocument(signingKey));
    return signingKey;
  }
}

export class MongoRefreshTokenStore implements RefreshTokenStore {
  private readonly collection: MongoCollection;

  constructor(db: MongoDbLike, options: ValkyrieMongoStoreOptions = {}) {
    this.collection = db.collection(options.refreshTokensCollectionName ?? 'valkyrie_refresh_tokens');
  }

  async store(record: RefreshTokenRecord): Promise<void> {
    const document = refreshRecordToDocument(record);
    document._id = document.refreshTokenId;
    await this.collection.replaceOne(
      { refreshTokenId: document.refreshTokenId },
      document,
      { upsert: true }
    );
  }

  async findByHash(tokenHash: string): Promise<RefreshTokenRecord | null> {
    const document = await this.collection.findOne({ tokenHash });
    return document ? refreshDocumentToRecord(document) : null;
  }

  async markConsumed(
    refreshTokenId: string,
    consumedAt: Date,
    replacementRefreshTokenId: string
  ): Promise<RefreshTokenRecord | null> {
    await this.collection.updateOne(
      { refreshTokenId },
      { $set: { consumedAt: new Date(consumedAt), replacedByRefreshTokenId: replacementRefreshTokenId } }
    );

    const document = await this.collection.findOne({ refreshTokenId });
    return document ? refreshDocumentToRecord(document) : null;
  }

  async revoke(refreshTokenId: string, revokedAt: Date, reason: string): Promise<void> {
    await this.collection.updateOne(
      { refreshTokenId },
      { $set: { revokedAt: new Date(revokedAt), revocationReason: reason } }
    );
  }

  async revokeFamily(tenantId: string, familyId: string, revokedAt: Date, reason: string): Promise<void> {
    await this.collection.updateMany(
      { tenantId, familyId, revokedAt: null },
      { $set: { revokedAt: new Date(revokedAt), revocationReason: reason } }
    );
  }
}

export class MongoTokenBlacklist implements TokenBlacklist {
  private readonly collection: MongoCollection;

  constructor(db: MongoDbLike, options: ValkyrieMongoStoreOptions = {}) {
    this.collection = db.collection(options.blacklistCollectionName ?? 'valkyrie_blacklist');
  }

  async isRevoked(tokenId: string, now = new Date()): Promise<boolean> {
    return Boolean(await this.collection.findOne({ tokenId, expiresAt: { $gt: now } }));
  }

  async revoke(tokenId: string, expiresAt: Date, reason = 'Revoked'): Promise<void> {
    if (new Date(expiresAt) <= new Date()) {
      return;
    }

    await this.collection.replaceOne(
      { tokenId },
      { _id: tokenId, tokenId, expiresAt: new Date(expiresAt), reason },
      { upsert: true }
    );
  }
}

export function createMongoStores(db: MongoDbLike, options: ValkyrieMongoStoreOptions = {}): Required<ValkyrieStores> {
  return {
    keyStore: new MongoTenantSigningKeyStore(db, options),
    refreshTokenStore: new MongoRefreshTokenStore(db, options),
    blacklist: new MongoTokenBlacklist(db, options),
    auditSink: new MongoValkyrieAuditSink(db, options)
  };
}

export function keyToMongoDocument(key: ValkyrieSigningKey): Record<string, unknown> {
  return {
    _id: `${key.tenantId}:${key.keyId}`,
    tenantId: key.tenantId,
    keyId: key.keyId,
    algorithm: key.algorithm,
    keyMaterial: key.exportKeyMaterial().toString('base64'),
    createdAt: key.createdAt,
    retiresAt: key.retiresAt,
    isActive: key.isActive
  };
}

export function mongoKeyDocumentToKey(document: Record<string, any>): ValkyrieSigningKey {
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
