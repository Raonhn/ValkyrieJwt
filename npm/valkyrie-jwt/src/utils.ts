import { createHash, randomBytes } from 'node:crypto';
import { reservedClaims, ValkyrieEncryptionAlgorithms, ValkyrieTokenProtection } from './constants';
import { SystemValkyrieClock } from './clock';
import type {
  DecodedValkyrieToken,
  NormalizedValkyrieJwtOptions,
  RefreshTokenRecord,
  ValkyrieJwtOptions,
  ValkyrieTokenRequest
} from './types';

export function createFingerprint(value: string | Buffer | Uint8Array): string {
  if (typeof value !== 'string' && !Buffer.isBuffer(value) && !(value instanceof Uint8Array)) {
    throw new TypeError('Fingerprint input must be a string, Buffer, or Uint8Array.');
  }

  return base64Url(createHash('sha256').update(value).digest());
}

export function createRandomFingerprint(bytes = 32): string {
  if (!Number.isInteger(bytes) || bytes < 16) {
    throw new RangeError('Fingerprint entropy must use at least 16 random bytes.');
  }

  return randomBytes(bytes).toString('base64url');
}

export function createRandomToken(bytes: number): string {
  return randomBytes(bytes).toString('base64url');
}

export function decodeToken(token: string): DecodedValkyrieToken {
  if (typeof token !== 'string') {
    throw new TypeError('JWT must be a string.');
  }

  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('JWT must contain header, payload and signature.');
  }

  return {
    header: parseSegment(parts[0], 'header'),
    payload: parseSegment(parts[1], 'payload'),
    signature: parts[2]
  };
}

export function assertTokenShape(token: string): DecodedValkyrieToken {
  const decoded = decodeToken(token);
  const payload = decoded.payload;

  for (const claim of ['iss', 'sub', 'exp', 'jti', 'tid']) {
    if (payload[claim] === undefined || payload[claim] === null || payload[claim] === '') {
      throw new Error(`JWT payload is missing '${claim}'.`);
    }
  }

  return decoded;
}

export function parseSegment(segment: string, name: string): Record<string, unknown> {
  try {
    return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
  } catch {
    throw new Error(`JWT ${name} is not valid base64url JSON.`);
  }
}

export function base64Url(input: string | Buffer | Uint8Array): string {
  return Buffer.from(input).toString('base64url');
}

export function normalizeOptions(options: ValkyrieJwtOptions): NormalizedValkyrieJwtOptions {
  const issuer = options.issuer ?? 'ValkyrieJwt';
  if (!issuer || typeof issuer !== 'string') {
    throw new Error('Issuer cannot be empty.');
  }

  return {
    issuer,
    accessTokenLifetimeSeconds: positiveSeconds(
      options.accessTokenLifetimeSeconds ?? secondsFromMs(options.accessTokenLifetimeMs) ?? 15 * 60,
      'Access token lifetime'
    ),
    refreshTokenLifetimeSeconds: positiveSeconds(
      options.refreshTokenLifetimeSeconds ?? secondsFromMs(options.refreshTokenLifetimeMs) ?? 30 * 24 * 60 * 60,
      'Refresh token lifetime'
    ),
    clockSkewSeconds: nonNegativeSeconds(
      options.clockSkewSeconds ?? secondsFromMs(options.clockSkewMs) ?? 60,
      'Clock skew'
    ),
    issueRefreshTokens: options.issueRefreshTokens ?? true,
    requireFingerprint: options.requireFingerprint ?? false,
    refreshTokenBytes: normalizeRefreshTokenBytes(options.refreshTokenBytes ?? 64),
    tokenProtection: options.tokenProtection ?? ValkyrieTokenProtection.Signed,
    contentEncryptionAlgorithm: options.contentEncryptionAlgorithm ?? ValkyrieEncryptionAlgorithms.A256Gcm,
    stores: options.stores,
    clock: options.clock ?? new SystemValkyrieClock()
  };
}

export function validateRequest(request: ValkyrieTokenRequest, requireFingerprint: boolean): void {
  validateTenant(request.tenantId);
  if (!request.subject || typeof request.subject !== 'string') {
    throw new Error('Subject cannot be empty.');
  }

  if (requireFingerprint && !request.fingerprint) {
    throw new Error('Fingerprint is required by options.');
  }
}

export function validateTenant(tenantId: string): void {
  if (!tenantId || typeof tenantId !== 'string') {
    throw new Error('Tenant id cannot be empty.');
  }
}

export function normalizeArray(values: readonly unknown[] | unknown): string[] {
  if (values === undefined || values === null) {
    return [];
  }

  const array = Array.isArray(values) ? values : [values];
  return [...new Set(
    array
      .filter((value): value is string => typeof value === 'string' && Boolean(value.trim()))
      .map((value) => value.trim())
  )];
}

export function stringValues(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value.flatMap((item) => stringValues(item));
  }

  if (typeof value === 'string') {
    return [value];
  }

  if (typeof value === 'number' || typeof value === 'boolean') {
    return [String(value)];
  }

  return [];
}

export function stringClaim(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

export function unixDate(value: unknown): Date | null {
  return typeof value === 'number' && Number.isFinite(value)
    ? new Date(value * 1000)
    : null;
}

export function toUnixSeconds(date: Date | string | number): number {
  return Math.floor(new Date(date).getTime() / 1000);
}

export function addSeconds(date: Date, seconds: number): Date {
  return new Date(new Date(date).getTime() + seconds * 1000);
}

export function isSupportedEncryption(encryption: string): boolean {
  return Object.values(ValkyrieEncryptionAlgorithms).includes(encryption as never);
}

export function includesAll(source: readonly string[], required?: readonly string[]): boolean {
  return (required ?? []).every((value) => source.includes(value));
}

export function includesAny(source: readonly string[], required?: readonly string[]): boolean {
  return !required || required.length === 0 || required.some((value) => source.includes(value));
}

export function clonePlainObject<TValue extends Record<string, unknown>>(value?: TValue | null): TValue {
  return JSON.parse(JSON.stringify(value ?? {}));
}

export function cloneRefreshTokenRecord(record: RefreshTokenRecord): RefreshTokenRecord {
  return {
    ...record,
    createdAt: new Date(record.createdAt),
    expiresAt: new Date(record.expiresAt),
    consumedAt: record.consumedAt ? new Date(record.consumedAt) : null,
    revokedAt: record.revokedAt ? new Date(record.revokedAt) : null,
    audiences: [...(record.audiences ?? [])],
    roles: [...(record.roles ?? [])],
    permissions: [...(record.permissions ?? [])],
    claims: clonePlainObject(record.claims ?? {})
  };
}

export function toBuffer(value: string | Buffer | Uint8Array, name: string): Buffer {
  if (typeof value === 'string') {
    return Buffer.from(value, 'base64');
  }

  if (Buffer.isBuffer(value)) {
    return value;
  }

  if (value instanceof Uint8Array) {
    return Buffer.from(value);
  }

  throw new TypeError(`${name} must be a base64 string, Buffer, or Uint8Array.`);
}

export function extractClaims(payload: Record<string, unknown>): Record<string, string[]> {
  const claims: Record<string, string[]> = {};
  for (const [key, value] of Object.entries(payload)) {
    const values = stringValues(value);
    if (values.length > 0) {
      claims[key] = values;
    }
  }

  return claims;
}

export function buildPayloadFromRequest(
  request: ValkyrieTokenRequest,
  issuer: string,
  accessTokenId: string,
  issuedAt: Date,
  expiresAt: Date
): Record<string, unknown> {
  const payload: Record<string, unknown> = {
    iss: issuer,
    sub: request.subject,
    iat: toUnixSeconds(issuedAt),
    nbf: toUnixSeconds(issuedAt),
    exp: toUnixSeconds(expiresAt),
    jti: accessTokenId,
    tid: request.tenantId
  };

  const audiences = normalizeArray(request.audiences);
  if (audiences.length === 1) {
    payload.aud = audiences[0];
  } else if (audiences.length > 1) {
    payload.aud = audiences;
  }

  const roles = normalizeArray(request.roles);
  if (roles.length > 0) {
    payload.roles = roles;
  }

  const permissions = normalizeArray(request.permissions);
  if (permissions.length > 0) {
    payload.permissions = permissions;
  }

  if (request.fingerprint) {
    payload.fp = createFingerprint(request.fingerprint);
  }

  for (const [claim, value] of Object.entries(request.claims ?? {})) {
    if (!reservedClaims.includes(claim as never)) {
      payload[claim] = value;
    }
  }

  return payload;
}

export function refreshFail(failureReason: string) {
  return {
    succeeded: false,
    failureReason,
    tokens: null
  };
}

function secondsFromMs(value?: number): number | undefined {
  return value === undefined ? undefined : value / 1000;
}

function positiveSeconds(value: number, name: string): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    throw new RangeError(`${name} must be positive.`);
  }

  return value;
}

function nonNegativeSeconds(value: number, name: string): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw new RangeError(`${name} cannot be negative.`);
  }

  return value;
}

function normalizeRefreshTokenBytes(value: number): number {
  if (!Number.isInteger(value) || value < 32) {
    throw new RangeError('Refresh tokens should use at least 32 random bytes.');
  }

  return value;
}
