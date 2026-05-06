import { randomBytes, randomUUID } from 'node:crypto';
import { ValkyrieAlgorithms } from '../constants';
import { NullValkyrieAuditSink } from '../audit';
import { SystemValkyrieClock } from '../clock';
import { isSupportedAlgorithm, ValkyrieSigningKey } from '../signing-key';
import type {
  RefreshTokenRecord,
  RefreshTokenStore,
  TenantSigningKeyStore,
  TokenBlacklist,
  ValkyrieClock,
  ValkyrieKeyRotationRequest,
  ValkyrieStores
} from '../types';
import { clonePlainObject, cloneRefreshTokenRecord, validateTenant } from '../utils';

export class InMemoryTenantSigningKeyStore implements TenantSigningKeyStore {
  private readonly clock: ValkyrieClock;
  private readonly keys = new Map<string, ValkyrieSigningKey[]>();

  constructor({ clock }: { clock?: ValkyrieClock } = {}) {
    this.clock = clock ?? new SystemValkyrieClock();
  }

  async getActiveKey(tenantId: string): Promise<ValkyrieSigningKey> {
    validateTenant(tenantId);

    const now = this.clock.utcNow();
    const keys = this.keys.get(tenantId) ?? [];
    const active = keys
      .filter((key) => key.isActive && (!key.retiresAt || key.retiresAt > now))
      .sort((left, right) => right.createdAt.getTime() - left.createdAt.getTime())[0];

    return active ?? this.rotate(tenantId);
  }

  async findKey(tenantId: string, keyId: string): Promise<ValkyrieSigningKey | null> {
    validateTenant(tenantId);
    if (!keyId) {
      return null;
    }

    return (this.keys.get(tenantId) ?? []).find((key) => key.keyId === keyId) ?? null;
  }

  async rotate(tenantId: string, request: ValkyrieKeyRotationRequest = {}): Promise<ValkyrieSigningKey> {
    validateTenant(tenantId);

    const algorithm = request.algorithm ?? ValkyrieAlgorithms.Hs256;
    if (!isSupportedAlgorithm(algorithm)) {
      throw new Error(`Algorithm '${algorithm}' is not supported.`);
    }

    const current = this.keys.get(tenantId) ?? [];
    const inactive = current.map((key) => key.withActive(false));
    const key = new ValkyrieSigningKey({
      tenantId,
      keyId: request.keyId ?? `vk_${randomUUID().replaceAll('-', '')}`,
      algorithm,
      keyMaterial: request.keyMaterial ?? randomBytes(64),
      createdAt: this.clock.utcNow(),
      retiresAt: request.retiresAt ?? null,
      isActive: true
    });

    this.keys.set(tenantId, [...inactive, key]);
    return key;
  }
}

export class InMemoryRefreshTokenStore implements RefreshTokenStore {
  private readonly recordsByHash = new Map<string, RefreshTokenRecord>();
  private readonly hashById = new Map<string, string>();

  async store(record: RefreshTokenRecord): Promise<void> {
    this.recordsByHash.set(record.tokenHash, cloneRefreshTokenRecord(record));
    this.hashById.set(record.refreshTokenId, record.tokenHash);
  }

  async findByHash(tokenHash: string): Promise<RefreshTokenRecord | null> {
    const record = this.recordsByHash.get(tokenHash);
    return record ? cloneRefreshTokenRecord(record) : null;
  }

  async markConsumed(
    refreshTokenId: string,
    consumedAt: Date,
    replacementRefreshTokenId: string
  ): Promise<RefreshTokenRecord | null> {
    const hash = this.hashById.get(refreshTokenId);
    if (!hash || !this.recordsByHash.has(hash)) {
      return null;
    }

    const updated: RefreshTokenRecord = {
      ...this.recordsByHash.get(hash)!,
      consumedAt: new Date(consumedAt),
      replacedByRefreshTokenId: replacementRefreshTokenId
    };

    this.recordsByHash.set(hash, updated);
    return cloneRefreshTokenRecord(updated);
  }

  async revoke(refreshTokenId: string, revokedAt: Date, reason: string): Promise<void> {
    const hash = this.hashById.get(refreshTokenId);
    if (!hash || !this.recordsByHash.has(hash)) {
      return;
    }

    this.recordsByHash.set(hash, {
      ...this.recordsByHash.get(hash)!,
      revokedAt: new Date(revokedAt),
      revocationReason: reason
    });
  }

  async revokeFamily(tenantId: string, familyId: string, revokedAt: Date, reason: string): Promise<void> {
    for (const [hash, record] of this.recordsByHash.entries()) {
      if (record.tenantId === tenantId && record.familyId === familyId && !record.revokedAt) {
        this.recordsByHash.set(hash, {
          ...record,
          revokedAt: new Date(revokedAt),
          revocationReason: reason
        });
      }
    }
  }
}

export class InMemoryTokenBlacklist implements TokenBlacklist {
  private readonly entries = new Map<string, { expiresAt: Date; reason: string }>();

  async isRevoked(tokenId: string, now = new Date()): Promise<boolean> {
    const entry = this.entries.get(tokenId);
    if (!entry) {
      return false;
    }

    if (entry.expiresAt <= now) {
      this.entries.delete(tokenId);
      return false;
    }

    return true;
  }

  async revoke(tokenId: string, expiresAt: Date, reason = 'Revoked'): Promise<void> {
    this.entries.set(tokenId, {
      expiresAt: new Date(expiresAt),
      reason
    });
  }
}

export function createMemoryStores(): Required<ValkyrieStores> {
  return {
    keyStore: new InMemoryTenantSigningKeyStore(),
    refreshTokenStore: new InMemoryRefreshTokenStore(),
    blacklist: new InMemoryTokenBlacklist(),
    auditSink: new NullValkyrieAuditSink()
  };
}

export function refreshRecordToDocument(record: RefreshTokenRecord): Record<string, unknown> {
  return {
    refreshTokenId: record.refreshTokenId,
    familyId: record.familyId,
    tenantId: record.tenantId,
    subject: record.subject,
    tokenHash: record.tokenHash,
    fingerprintHash: record.fingerprintHash,
    createdAt: new Date(record.createdAt),
    expiresAt: new Date(record.expiresAt),
    audiences: [...(record.audiences ?? [])],
    roles: [...(record.roles ?? [])],
    permissions: [...(record.permissions ?? [])],
    claims: clonePlainObject(record.claims ?? {}),
    claimsJson: JSON.stringify(record.claims ?? {}),
    consumedAt: record.consumedAt ? new Date(record.consumedAt) : null,
    replacedByRefreshTokenId: record.replacedByRefreshTokenId ?? null,
    revokedAt: record.revokedAt ? new Date(record.revokedAt) : null,
    revocationReason: record.revocationReason ?? null
  };
}

export function refreshDocumentToRecord(document: Record<string, any>): RefreshTokenRecord {
  return {
    refreshTokenId: document.refreshTokenId,
    familyId: document.familyId,
    tenantId: document.tenantId,
    subject: document.subject,
    tokenHash: document.tokenHash,
    fingerprintHash: document.fingerprintHash ?? null,
    createdAt: new Date(document.createdAt),
    expiresAt: new Date(document.expiresAt),
    audiences: [...(document.audiences ?? [])],
    roles: [...(document.roles ?? [])],
    permissions: [...(document.permissions ?? [])],
    claims: document.claims ? clonePlainObject(document.claims) : parseClaimsJson(document.claimsJson),
    consumedAt: document.consumedAt ? new Date(document.consumedAt) : null,
    replacedByRefreshTokenId: document.replacedByRefreshTokenId ?? null,
    revokedAt: document.revokedAt ? new Date(document.revokedAt) : null,
    revocationReason: document.revocationReason ?? null
  };
}

function parseClaimsJson(claimsJson?: string): Record<string, unknown> {
  if (!claimsJson) {
    return {};
  }

  try {
    return JSON.parse(claimsJson);
  } catch {
    return {};
  }
}
