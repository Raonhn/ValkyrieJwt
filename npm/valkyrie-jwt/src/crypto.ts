import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual
} from 'node:crypto';
import { ValkyrieAlgorithms } from './constants';
import type { ValkyrieSigningKey } from './signing-key';

export interface AesGcmEncryptionResult {
  nonce: Buffer;
  ciphertext: Buffer;
  tag: Buffer;
}

export function sign(data: Buffer, key: ValkyrieSigningKey): Buffer {
  const digest = {
    [ValkyrieAlgorithms.Hs256]: 'sha256',
    [ValkyrieAlgorithms.Hs384]: 'sha384',
    [ValkyrieAlgorithms.Hs512]: 'sha512'
  }[key.algorithm];

  if (!digest) {
    throw new Error(`Unsupported JWT algorithm '${key.algorithm}'.`);
  }

  return createHmac(digest, key.keyMaterial).update(data).digest();
}

export function encryptA256Gcm({
  plaintext,
  key,
  associatedData
}: {
  plaintext: Buffer;
  key: ValkyrieSigningKey;
  associatedData: Buffer;
}): AesGcmEncryptionResult {
  const nonce = randomNonce();
  const encryptionKey = deriveA256GcmKey(key);
  const cipher = createCipheriv('aes-256-gcm', encryptionKey, nonce, { authTagLength: 16 });
  cipher.setAAD(associatedData);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { nonce, ciphertext, tag };
}

export function decryptA256Gcm({
  nonce,
  ciphertext,
  tag,
  key,
  associatedData
}: {
  nonce: Buffer;
  ciphertext: Buffer;
  tag: Buffer;
  key: ValkyrieSigningKey;
  associatedData: Buffer;
}): Buffer {
  const encryptionKey = deriveA256GcmKey(key);
  const decipher = createDecipheriv('aes-256-gcm', encryptionKey, nonce, { authTagLength: 16 });
  decipher.setAAD(associatedData);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

export function fixedEquals(left: Buffer, right: Buffer): boolean {
  return left.length === right.length && timingSafeEqual(left, right);
}

function deriveA256GcmKey(key: ValkyrieSigningKey): Buffer {
  const purpose = Buffer.from(`ValkyrieJwt:${key.tenantId}:${key.keyId}:A256GCM`, 'utf8');
  return createHash('sha256').update(Buffer.concat([key.keyMaterial, purpose])).digest();
}

function randomNonce(): Buffer {
  return randomBytes(12);
}
