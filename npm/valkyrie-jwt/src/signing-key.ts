import { ValkyrieAlgorithms } from './constants';
import type { ValkyrieAlgorithm, ValkyrieSigningKeyOptions } from './types';
import { toBuffer } from './utils';

export class ValkyrieSigningKey {
  readonly tenantId: string;
  readonly keyId: string;
  readonly algorithm: ValkyrieAlgorithm;
  readonly keyMaterial: Buffer;
  readonly createdAt: Date;
  readonly retiresAt: Date | null;
  readonly isActive: boolean;

  constructor({
    tenantId,
    keyId,
    algorithm = ValkyrieAlgorithms.Hs256,
    keyMaterial,
    createdAt = new Date(),
    retiresAt = null,
    isActive = true
  }: ValkyrieSigningKeyOptions) {
    if (!tenantId || typeof tenantId !== 'string') {
      throw new Error('Tenant id cannot be empty.');
    }

    if (!keyId || typeof keyId !== 'string') {
      throw new Error('Key id cannot be empty.');
    }

    if (!isSupportedAlgorithm(algorithm)) {
      throw new Error(`Algorithm '${algorithm}' is not supported.`);
    }

    const material = toBuffer(keyMaterial, 'keyMaterial');
    if (material.length < 32) {
      throw new Error('Signing keys should contain at least 32 bytes.');
    }

    this.tenantId = tenantId;
    this.keyId = keyId;
    this.algorithm = algorithm;
    this.keyMaterial = Buffer.from(material);
    this.createdAt = new Date(createdAt);
    this.retiresAt = retiresAt ? new Date(retiresAt) : null;
    this.isActive = Boolean(isActive);
  }

  exportKeyMaterial(): Buffer {
    return Buffer.from(this.keyMaterial);
  }

  withActive(isActive: boolean): ValkyrieSigningKey {
    return new ValkyrieSigningKey({
      tenantId: this.tenantId,
      keyId: this.keyId,
      algorithm: this.algorithm,
      keyMaterial: this.keyMaterial,
      createdAt: this.createdAt,
      retiresAt: this.retiresAt,
      isActive
    });
  }
}

export function isSupportedAlgorithm(algorithm: string): algorithm is ValkyrieAlgorithm {
  return Object.values(ValkyrieAlgorithms).includes(algorithm as never);
}
