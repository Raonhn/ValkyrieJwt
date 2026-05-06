import {
  allReservedClaims,
  jsonKeys,
  reverseJsonKeys,
  ValkyrieAlgorithms,
  ValkyrieTokenProtection
} from './constants';
import type { ValkyrieAlgorithm, ValkyrieEncryptionAlgorithm, ValkyrieTokenProtectionMode } from './types';
import {
  createFingerprint,
  isSupportedEncryption,
  normalizeArray,
  toUnixSeconds,
  validateTenant
} from './utils';
import { isSupportedAlgorithm } from './signing-key';

export class ValkyrieJwtBody {
  issuer = '';
  subject = '';
  audiences: string[] = [];
  expiresAtUnixTime?: number;
  notBeforeUnixTime?: number;
  issuedAtUnixTime?: number;
  tokenId = '';
  tenantId = '';
  roles: string[] = [];
  permissions: string[] = [];
  fingerprintHash?: string;
  fingerprint?: string;
  signature: ValkyrieAlgorithm | '' = ValkyrieAlgorithms.Hs256;
  encryption: ValkyrieEncryptionAlgorithm | '' = '';
  [claim: string]: unknown;

  constructor(values: Partial<ValkyrieJwtBody> & Record<string, unknown> = {}) {
    Object.assign(this, values);
    this.issuer = String(values.issuer ?? this.issuer);
    this.subject = String(values.subject ?? this.subject);
    this.audiences = normalizeArray(values.audiences ?? this.audiences);
    this.tokenId = String(values.tokenId ?? this.tokenId);
    this.tenantId = String(values.tenantId ?? this.tenantId);
    this.roles = normalizeArray(values.roles ?? this.roles);
    this.permissions = normalizeArray(values.permissions ?? this.permissions);
    this.signature = (values.signature as ValkyrieAlgorithm | '') ?? this.signature;
    this.encryption = (values.encryption as ValkyrieEncryptionAlgorithm | '') ?? this.encryption;
  }
}

export function validateBodyRequest(
  tenantId: string,
  subject: string,
  body: ValkyrieJwtBody | Record<string, unknown>,
  requireFingerprint: boolean
): void {
  validateTenant(tenantId);
  if (!subject || typeof subject !== 'string') {
    throw new Error('Subject cannot be empty.');
  }

  if (!body) {
    throw new Error('Body cannot be empty.');
  }

  if (requireFingerprint && !body.fingerprint) {
    throw new Error('Fingerprint is required by options.');
  }
}

export function bodyToPayload(body: ValkyrieJwtBody): Record<string, unknown> {
  const payload: Record<string, unknown> = {};

  for (const [key, value] of Object.entries(body)) {
    if (key === 'fingerprint' || value === undefined) {
      continue;
    }

    const jsonKey = (jsonKeys as Record<string, string>)[key] ?? key;
    payload[jsonKey] = value;
  }

  return payload;
}

export function bodyFromPayload<TBody extends ValkyrieJwtBody = ValkyrieJwtBody>(
  payload: Record<string, unknown>
): TBody {
  const body = new ValkyrieJwtBody();
  for (const [key, value] of Object.entries(payload)) {
    const bodyKey = reverseJsonKeys.get(key) ?? key;
    body[bodyKey] = value;
  }

  body.audiences = normalizeArray(body.audiences);
  body.roles = normalizeArray(body.roles);
  body.permissions = normalizeArray(body.permissions);
  body.signature = (body.signature as ValkyrieAlgorithm | '') ?? '';
  body.encryption = (body.encryption as ValkyrieEncryptionAlgorithm | '') ?? '';
  return body as TBody;
}

export function prepareBody(
  body: ValkyrieJwtBody,
  values: {
    issuer: string;
    tenantId: string;
    subject: string;
    tokenId: string;
    issuedAt: Date;
    expiresAt: Date;
  }
): void {
  body.issuer = values.issuer;
  body.tenantId = values.tenantId;
  body.subject = values.subject;
  body.tokenId = values.tokenId;
  body.issuedAtUnixTime = toUnixSeconds(values.issuedAt);
  body.notBeforeUnixTime = toUnixSeconds(values.issuedAt);
  body.expiresAtUnixTime = toUnixSeconds(values.expiresAt);
  body.audiences = normalizeArray(body.audiences);
  body.roles = normalizeArray(body.roles);
  body.permissions = normalizeArray(body.permissions);
  body.fingerprintHash = body.fingerprint ? createFingerprint(body.fingerprint) : undefined;
}

export function resolveProtection(body: ValkyrieJwtBody): ValkyrieTokenProtectionMode {
  const hasSignature = Boolean(body.signature);
  const hasEncryption = Boolean(body.encryption);

  if (hasSignature && !isSupportedAlgorithm(body.signature)) {
    throw new Error(`Signature algorithm '${body.signature}' is not supported.`);
  }

  if (hasEncryption && !isSupportedEncryption(body.encryption)) {
    throw new Error(`Encryption algorithm '${body.encryption}' is not supported.`);
  }

  if (hasSignature && hasEncryption) {
    return ValkyrieTokenProtection.SignedAndEncrypted;
  }

  if (hasSignature) {
    return ValkyrieTokenProtection.Signed;
  }

  if (hasEncryption) {
    return ValkyrieTokenProtection.Encrypted;
  }

  throw new Error('Body must define at least signature or encryption. Unprotected JWTs are not supported.');
}

export function extractCustomClaims(payload: Record<string, unknown>): Record<string, unknown> {
  const claims: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(payload)) {
    if (!allReservedClaims.has(key)) {
      claims[key] = value;
    }
  }

  return claims;
}
