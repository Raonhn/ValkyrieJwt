import type { ValkyrieAlgorithms, ValkyrieEncryptionAlgorithms, ValkyrieTokenProtection } from './constants';
import type { ValkyrieJwtBody } from './body';
import type { ValkyrieSigningKey } from './signing-key';

export type ValkyrieAlgorithm = (typeof ValkyrieAlgorithms)[keyof typeof ValkyrieAlgorithms];
export type ValkyrieEncryptionAlgorithm = (typeof ValkyrieEncryptionAlgorithms)[keyof typeof ValkyrieEncryptionAlgorithms];
export type ValkyrieTokenProtectionMode = (typeof ValkyrieTokenProtection)[keyof typeof ValkyrieTokenProtection];

export interface DecodedValkyrieToken {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signature: string;
}

export interface ValkyrieTokenPair {
  accessToken: string;
  accessTokenId: string;
  accessTokenExpiresAt: Date;
  refreshToken: string | null;
  refreshTokenId: string | null;
  refreshTokenExpiresAt: Date | null;
  tenantId: string;
  subject: string;
  keyId: string;
}

export interface ValkyrieTokenRequest {
  tenantId: string;
  subject: string;
  audiences?: readonly string[];
  roles?: readonly string[];
  permissions?: readonly string[];
  claims?: Record<string, unknown>;
  fingerprint?: string | null;
}

export interface ValkyrieTokenValidationParameters {
  expectedTenantId?: string;
  expectedAudience?: string;
  fingerprint?: string | null;
  skipBlacklist?: boolean;
}

export interface ValkyrieValidationResult {
  succeeded: boolean;
  failureReason: string | null;
  tokenId?: string;
  tenantId?: string;
  subject?: string | null;
  keyId?: string;
  expiresAt?: Date;
  audiences?: string[];
  roles?: string[];
  permissions?: string[];
  claims?: Record<string, string[]>;
  rawPayloadJson?: string;
  body?: ValkyrieJwtBody;
}

export interface ValkyrieBodyValidationResult<TBody extends ValkyrieJwtBody = ValkyrieJwtBody> {
  succeeded: boolean;
  failureReason: string | null;
  validation: ValkyrieValidationResult;
  body: TBody | null;
}

export interface ValkyrieRefreshResult {
  succeeded: boolean;
  failureReason: string | null;
  tokens: ValkyrieTokenPair | null;
}

export interface ValkyrieRequirement {
  tenantId?: string;
  subject?: string;
  allRoles?: readonly string[];
  anyRoles?: readonly string[];
  allPermissions?: readonly string[];
  anyPermissions?: readonly string[];
}

export interface ValkyrieAuditEvent {
  name: string;
  tenantId: string | null;
  subject: string | null;
  tokenId: string | null;
  occurredAt: Date;
  data: Record<string, string | null | undefined>;
}

export interface ValkyrieClock {
  utcNow(): Date;
}

export interface ValkyrieSigningKeyOptions {
  tenantId: string;
  keyId: string;
  algorithm?: ValkyrieAlgorithm;
  keyMaterial: string | Buffer | Uint8Array;
  createdAt?: Date | string;
  retiresAt?: Date | string | null;
  isActive?: boolean;
}

export interface ValkyrieKeyRotationRequest {
  keyId?: string;
  algorithm?: ValkyrieAlgorithm;
  keyMaterial?: string | Buffer | Uint8Array;
  retiresAt?: Date | string | null;
}

export interface RefreshTokenRecord {
  refreshTokenId: string;
  familyId: string;
  tenantId: string;
  subject: string;
  tokenHash: string;
  fingerprintHash: string | null;
  createdAt: Date;
  expiresAt: Date;
  audiences: string[];
  roles: string[];
  permissions: string[];
  claims: Record<string, unknown>;
  consumedAt: Date | null;
  replacedByRefreshTokenId: string | null;
  revokedAt: Date | null;
  revocationReason: string | null;
}

export interface TenantSigningKeyStore {
  getActiveKey(tenantId: string): Promise<ValkyrieSigningKey>;
  findKey(tenantId: string, keyId: string): Promise<ValkyrieSigningKey | null>;
  rotate(tenantId: string, request?: ValkyrieKeyRotationRequest): Promise<ValkyrieSigningKey>;
}

export interface RefreshTokenStore {
  store(record: RefreshTokenRecord): Promise<void>;
  findByHash(tokenHash: string): Promise<RefreshTokenRecord | null>;
  markConsumed(refreshTokenId: string, consumedAt: Date, replacementRefreshTokenId: string): Promise<RefreshTokenRecord | null>;
  revoke(refreshTokenId: string, revokedAt: Date, reason: string): Promise<void>;
  revokeFamily(tenantId: string, familyId: string, revokedAt: Date, reason: string): Promise<void>;
}

export interface TokenBlacklist {
  isRevoked(tokenId: string, now?: Date): Promise<boolean>;
  revoke(tokenId: string, expiresAt: Date, reason?: string): Promise<void>;
}

export interface ValkyrieAuditSink {
  write(auditEvent: ValkyrieAuditEvent): Promise<void>;
}

export interface ValkyrieStores {
  keyStore?: TenantSigningKeyStore;
  refreshTokenStore?: RefreshTokenStore;
  blacklist?: TokenBlacklist;
  auditSink?: ValkyrieAuditSink;
}

export interface ValkyrieJwtOptions {
  issuer?: string;
  accessTokenLifetimeSeconds?: number;
  refreshTokenLifetimeSeconds?: number;
  clockSkewSeconds?: number;
  accessTokenLifetimeMs?: number;
  refreshTokenLifetimeMs?: number;
  clockSkewMs?: number;
  issueRefreshTokens?: boolean;
  requireFingerprint?: boolean;
  refreshTokenBytes?: number;
  tokenProtection?: ValkyrieTokenProtectionMode;
  contentEncryptionAlgorithm?: ValkyrieEncryptionAlgorithm;
  stores?: ValkyrieStores;
  clock?: ValkyrieClock;
}

export interface NormalizedValkyrieJwtOptions extends Required<Omit<
  ValkyrieJwtOptions,
  | 'accessTokenLifetimeMs'
  | 'refreshTokenLifetimeMs'
  | 'clockSkewMs'
  | 'stores'
>> {
  stores?: ValkyrieStores;
}

export interface ValkyrieRedisStoreOptions {
  keyPrefix?: string;
  auditStreamName?: string;
  clock?: ValkyrieClock;
}

export interface ValkyrieMongoStoreOptions {
  signingKeysCollectionName?: string;
  refreshTokensCollectionName?: string;
  blacklistCollectionName?: string;
  auditEventsCollectionName?: string;
  clock?: ValkyrieClock;
}
