export type ValkyrieAlgorithm = "HS256" | "HS384" | "HS512";
export type ValkyrieEncryptionAlgorithm = "A256GCM";
export type ValkyrieTokenProtectionMode = "signed" | "encrypted" | "signedAndEncrypted";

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

export declare const ValkyrieAlgorithms: Readonly<{
  Hs256: "HS256";
  Hs384: "HS384";
  Hs512: "HS512";
}>;

export declare const ValkyrieEncryptionAlgorithms: Readonly<{
  A256Gcm: "A256GCM";
}>;

export declare const ValkyrieTokenProtection: Readonly<{
  Signed: "signed";
  Encrypted: "encrypted";
  SignedAndEncrypted: "signedAndEncrypted";
}>;

export declare const reservedClaims: readonly string[];

export declare class ValkyrieJwtBody {
  constructor(values?: Partial<ValkyrieJwtBody> & Record<string, unknown>);
  issuer: string;
  subject: string;
  audiences: string[];
  expiresAtUnixTime?: number;
  notBeforeUnixTime?: number;
  issuedAtUnixTime?: number;
  tokenId: string;
  tenantId: string;
  roles: string[];
  permissions: string[];
  fingerprintHash?: string;
  fingerprint?: string;
  signature: ValkyrieAlgorithm | "";
  encryption: ValkyrieEncryptionAlgorithm | "";
  [claim: string]: unknown;
}

export declare class ValkyrieSigningKey {
  constructor(options: ValkyrieSigningKeyOptions);
  tenantId: string;
  keyId: string;
  algorithm: ValkyrieAlgorithm;
  keyMaterial: Buffer;
  createdAt: Date;
  retiresAt: Date | null;
  isActive: boolean;
  exportKeyMaterial(): Buffer;
  withActive(isActive: boolean): ValkyrieSigningKey;
}

export declare class InMemoryTenantSigningKeyStore implements TenantSigningKeyStore {
  constructor(options?: { clock?: ValkyrieClock });
  getActiveKey(tenantId: string): Promise<ValkyrieSigningKey>;
  findKey(tenantId: string, keyId: string): Promise<ValkyrieSigningKey | null>;
  rotate(tenantId: string, request?: ValkyrieKeyRotationRequest): Promise<ValkyrieSigningKey>;
}

export declare class InMemoryRefreshTokenStore implements RefreshTokenStore {
  store(record: RefreshTokenRecord): Promise<void>;
  findByHash(tokenHash: string): Promise<RefreshTokenRecord | null>;
  markConsumed(refreshTokenId: string, consumedAt: Date, replacementRefreshTokenId: string): Promise<RefreshTokenRecord | null>;
  revoke(refreshTokenId: string, revokedAt: Date, reason: string): Promise<void>;
  revokeFamily(tenantId: string, familyId: string, revokedAt: Date, reason: string): Promise<void>;
}

export declare class InMemoryTokenBlacklist implements TokenBlacklist {
  isRevoked(tokenId: string, now?: Date): Promise<boolean>;
  revoke(tokenId: string, expiresAt: Date, reason?: string): Promise<void>;
}

export declare class RedisTenantSigningKeyStore implements TenantSigningKeyStore {
  constructor(redis: unknown, options?: ValkyrieRedisStoreOptions);
  getActiveKey(tenantId: string): Promise<ValkyrieSigningKey>;
  findKey(tenantId: string, keyId: string): Promise<ValkyrieSigningKey | null>;
  rotate(tenantId: string, request?: ValkyrieKeyRotationRequest): Promise<ValkyrieSigningKey>;
}

export declare class RedisRefreshTokenStore implements RefreshTokenStore {
  constructor(redis: unknown, options?: ValkyrieRedisStoreOptions);
  store(record: RefreshTokenRecord): Promise<void>;
  findByHash(tokenHash: string): Promise<RefreshTokenRecord | null>;
  markConsumed(refreshTokenId: string, consumedAt: Date, replacementRefreshTokenId: string): Promise<RefreshTokenRecord | null>;
  revoke(refreshTokenId: string, revokedAt: Date, reason: string): Promise<void>;
  revokeFamily(tenantId: string, familyId: string, revokedAt: Date, reason: string): Promise<void>;
}

export declare class RedisTokenBlacklist implements TokenBlacklist {
  constructor(redis: unknown, options?: ValkyrieRedisStoreOptions);
  isRevoked(tokenId: string, now?: Date): Promise<boolean>;
  revoke(tokenId: string, expiresAt: Date, reason?: string): Promise<void>;
}

export declare class RedisValkyrieAuditSink implements ValkyrieAuditSink {
  constructor(redis: unknown, options?: ValkyrieRedisStoreOptions);
  write(auditEvent: ValkyrieAuditEvent): Promise<void>;
}

export declare class MongoTenantSigningKeyStore implements TenantSigningKeyStore {
  constructor(db: { collection(name: string): unknown }, options?: ValkyrieMongoStoreOptions);
  getActiveKey(tenantId: string): Promise<ValkyrieSigningKey>;
  findKey(tenantId: string, keyId: string): Promise<ValkyrieSigningKey | null>;
  rotate(tenantId: string, request?: ValkyrieKeyRotationRequest): Promise<ValkyrieSigningKey>;
}

export declare class MongoRefreshTokenStore implements RefreshTokenStore {
  constructor(db: { collection(name: string): unknown }, options?: ValkyrieMongoStoreOptions);
  store(record: RefreshTokenRecord): Promise<void>;
  findByHash(tokenHash: string): Promise<RefreshTokenRecord | null>;
  markConsumed(refreshTokenId: string, consumedAt: Date, replacementRefreshTokenId: string): Promise<RefreshTokenRecord | null>;
  revoke(refreshTokenId: string, revokedAt: Date, reason: string): Promise<void>;
  revokeFamily(tenantId: string, familyId: string, revokedAt: Date, reason: string): Promise<void>;
}

export declare class MongoTokenBlacklist implements TokenBlacklist {
  constructor(db: { collection(name: string): unknown }, options?: ValkyrieMongoStoreOptions);
  isRevoked(tokenId: string, now?: Date): Promise<boolean>;
  revoke(tokenId: string, expiresAt: Date, reason?: string): Promise<void>;
}

export declare class MongoValkyrieAuditSink implements ValkyrieAuditSink {
  constructor(db: { collection(name: string): unknown }, options?: ValkyrieMongoStoreOptions);
  write(auditEvent: ValkyrieAuditEvent): Promise<void>;
}

export declare class NullValkyrieAuditSink implements ValkyrieAuditSink {
  write(auditEvent: ValkyrieAuditEvent): Promise<void>;
}

export declare class InMemoryValkyrieAuditSink implements ValkyrieAuditSink {
  events: ValkyrieAuditEvent[];
  write(auditEvent: ValkyrieAuditEvent): Promise<void>;
}

export declare class SystemValkyrieClock implements ValkyrieClock {
  utcNow(): Date;
}

export declare class ValkyrieAuthorizationService {
  authorize(validation: ValkyrieValidationResult, requirement?: ValkyrieRequirement): boolean;
}

export declare class ValkyrieJwtService {
  constructor(issuer?: string, options?: Omit<ValkyrieJwtOptions, "issuer">);
  constructor(options?: ValkyrieJwtOptions);
  generate(request: ValkyrieTokenRequest): Promise<ValkyrieTokenPair>;
  generate<TBody extends ValkyrieJwtBody>(tenantId: string, subject: string, body: TBody): Promise<ValkyrieTokenPair>;
  generateAsync(request: ValkyrieTokenRequest): Promise<ValkyrieTokenPair>;
  generateAsync<TBody extends ValkyrieJwtBody>(tenantId: string, subject: string, body: TBody): Promise<ValkyrieTokenPair>;
  validate(token: string, parameters?: ValkyrieTokenValidationParameters): Promise<ValkyrieValidationResult>;
  validateBody<TBody extends ValkyrieJwtBody = ValkyrieJwtBody>(
    token: string,
    parameters?: ValkyrieTokenValidationParameters
  ): Promise<ValkyrieBodyValidationResult<TBody>>;
  decryptBody<TBody extends ValkyrieJwtBody = ValkyrieJwtBody>(
    token: string,
    key?: ValkyrieSigningKey | ValkyrieSigningKeyOptions
  ): Promise<TBody>;
  refresh(refreshToken: string, fingerprint?: string | null): Promise<ValkyrieRefreshResult>;
  revokeAccessToken(accessToken: string, fingerprint?: string | null, reason?: string): Promise<ValkyrieValidationResult>;
  revokeRefreshToken(refreshToken: string, reason?: string): Promise<void>;
  rotateSigningKey(tenantId: string, request?: ValkyrieKeyRotationRequest): Promise<ValkyrieSigningKey>;
  rotateSigningKeyAsync(tenantId: string, request?: ValkyrieKeyRotationRequest): Promise<ValkyrieSigningKey>;
}

export declare function createFingerprint(value: string | Buffer | Uint8Array): string;
export declare function createRandomFingerprint(bytes?: number): string;
export declare function decodeToken(token: string): DecodedValkyrieToken;
export declare function assertTokenShape(token: string): DecodedValkyrieToken;
export declare function createMemoryStores(): Required<ValkyrieStores>;
export declare function createRedisStores(redis: unknown, options?: ValkyrieRedisStoreOptions): Required<ValkyrieStores>;
export declare function createMongoStores(
  db: { collection(name: string): unknown },
  options?: ValkyrieMongoStoreOptions
): Required<ValkyrieStores>;
