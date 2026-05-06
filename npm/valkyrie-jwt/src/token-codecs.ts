import { jweDirectAlgorithm, nestedJwtContentType, ValkyrieTokenProtection } from './constants';
import { decryptA256Gcm, encryptA256Gcm, fixedEquals, sign } from './crypto';
import type { ValkyrieSigningKey } from './signing-key';
import type { ValkyrieTokenProtectionMode } from './types';
import { base64Url, isSupportedEncryption, parseSegment, stringClaim } from './utils';

export function createAccessTokenFromPayload(
  payload: Record<string, unknown>,
  key: ValkyrieSigningKey,
  tenantId: string,
  protection: ValkyrieTokenProtectionMode,
  encryption: string
): string {
  switch (protection) {
    case ValkyrieTokenProtection.Signed:
      return createSignedToken(payload, key);
    case ValkyrieTokenProtection.Encrypted:
      return createEncryptedToken(Buffer.from(JSON.stringify(payload), 'utf8'), key, tenantId, encryption, null);
    case ValkyrieTokenProtection.SignedAndEncrypted:
      return createEncryptedToken(
        Buffer.from(createSignedToken(payload, key), 'utf8'),
        key,
        tenantId,
        encryption,
        nestedJwtContentType
      );
    default:
      throw new Error(`Token protection mode '${protection}' is not supported.`);
  }
}

export function createSignedToken(payload: Record<string, unknown>, key: ValkyrieSigningKey): string {
  const header = {
    typ: 'JWT',
    alg: key.algorithm,
    kid: key.keyId
  };

  const encodedHeader = base64Url(JSON.stringify(header));
  const encodedPayload = base64Url(JSON.stringify(payload));
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const signature = sign(Buffer.from(signingInput, 'utf8'), key);
  return `${signingInput}.${base64Url(signature)}`;
}

export function createEncryptedToken(
  plaintext: Buffer,
  key: ValkyrieSigningKey,
  tenantId: string,
  encryption: string,
  contentType: string | null
): string {
  const header: Record<string, unknown> = {
    typ: 'JWT',
    alg: jweDirectAlgorithm,
    enc: encryption,
    kid: key.keyId,
    tid: tenantId
  };

  if (contentType) {
    header.cty = contentType;
  }

  const encodedHeader = base64Url(JSON.stringify(header));
  const encrypted = encryptA256Gcm({
    plaintext,
    key,
    associatedData: Buffer.from(encodedHeader, 'ascii')
  });

  return [
    encodedHeader,
    '',
    base64Url(encrypted.nonce),
    base64Url(encrypted.ciphertext),
    base64Url(encrypted.tag)
  ].join('.');
}

export function readPayloadWithKey(token: string, key: ValkyrieSigningKey): string {
  const parts = token.split('.');
  if (parts.length === 3) {
    return readSignedPayloadWithKey(parts, key);
  }

  if (parts.length === 5) {
    return readEncryptedPayloadWithKey(parts, key);
  }

  throw new Error('Token must be compact JWS or compact JWE.');
}

export function readSignedPayloadWithKey(parts: string[], key: ValkyrieSigningKey): string {
  const header = parseSegment(parts[0], 'header');
  if (header.alg !== key.algorithm) {
    throw new Error('Token algorithm does not match the provided key.');
  }

  if (header.kid && header.kid !== key.keyId) {
    throw new Error('Token key id does not match the provided key.');
  }

  const expectedSignature = sign(Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8'), key);
  const actualSignature = Buffer.from(parts[2], 'base64url');
  if (!fixedEquals(expectedSignature, actualSignature)) {
    throw new Error('Token signature is invalid for the provided key.');
  }

  return Buffer.from(parts[1], 'base64url').toString('utf8');
}

export function readEncryptedPayloadWithKey(parts: string[], key: ValkyrieSigningKey): string {
  const header = parseSegment(parts[0], 'header');
  const algorithm = stringClaim(header.alg);
  const encryption = stringClaim(header.enc);
  const keyId = stringClaim(header.kid);
  const tenantId = stringClaim(header.tid);
  const contentType = stringClaim(header.cty);

  if (algorithm !== jweDirectAlgorithm) {
    throw new Error('Encrypted token key management algorithm is unsupported.');
  }

  if (!encryption || !isSupportedEncryption(encryption)) {
    throw new Error('Encrypted token content encryption algorithm is unsupported.');
  }

  if (keyId && keyId !== key.keyId) {
    throw new Error('Encrypted token key id does not match the provided key.');
  }

  if (tenantId && tenantId !== key.tenantId) {
    throw new Error('Encrypted token tenant does not match the provided key.');
  }

  if (parts[1].length > 0) {
    throw new Error('Encrypted token uses an unsupported key management mode.');
  }

  const plaintext = decryptA256Gcm({
    nonce: Buffer.from(parts[2], 'base64url'),
    ciphertext: Buffer.from(parts[3], 'base64url'),
    tag: Buffer.from(parts[4], 'base64url'),
    key,
    associatedData: Buffer.from(parts[0], 'ascii')
  });

  if (contentType === nestedJwtContentType) {
    return readSignedPayloadWithKey(plaintext.toString('utf8').split('.'), key);
  }

  if (contentType) {
    throw new Error('Encrypted token content type is unsupported.');
  }

  return plaintext.toString('utf8');
}
