'use strict';

const {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
  randomUUID,
  timingSafeEqual
} = require('node:crypto');

const ValkyrieAlgorithms = Object.freeze({
  Hs256: 'HS256',
  Hs384: 'HS384',
  Hs512: 'HS512'
});

const ValkyrieEncryptionAlgorithms = Object.freeze({
  A256Gcm: 'A256GCM'
});

const ValkyrieTokenProtection = Object.freeze({
  Signed: 'signed',
  Encrypted: 'encrypted',
  SignedAndEncrypted: 'signedAndEncrypted'
});

const reservedClaims = Object.freeze([
  'iss',
  'sub',
  'aud',
  'exp',
  'nbf',
  'iat',
  'jti',
  'tid',
  'roles',
  'permissions',
  'fp'
]);

const allReservedClaims = new Set([
  ...reservedClaims,
  'signature',
  'encryption'
]);

const jsonKeys = Object.freeze({
  issuer: 'iss',
  subject: 'sub',
  audiences: 'aud',
  expiresAtUnixTime: 'exp',
  notBeforeUnixTime: 'nbf',
  issuedAtUnixTime: 'iat',
  tokenId: 'jti',
  tenantId: 'tid',
  roles: 'roles',
  permissions: 'permissions',
  fingerprintHash: 'fp',
  signature: 'signature',
  encryption: 'encryption'
});

const reverseJsonKeys = new Map(Object.entries(jsonKeys).map(([key, value]) => [value, key]));
const nestedJwtContentType = 'JWT';
const jweDirectAlgorithm = 'dir';

class ValkyrieJwtBody {
  constructor(values = {}) {
    this.issuer = values.issuer ?? '';
    this.subject = values.subject ?? '';
    this.audiences = values.audiences ?? [];
    this.expiresAtUnixTime = values.expiresAtUnixTime;
    this.notBeforeUnixTime = values.notBeforeUnixTime;
    this.issuedAtUnixTime = values.issuedAtUnixTime;
    this.tokenId = values.tokenId ?? '';
    this.tenantId = values.tenantId ?? '';
    this.roles = values.roles ?? [];
    this.permissions = values.permissions ?? [];
    this.fingerprintHash = values.fingerprintHash;
    this.fingerprint = values.fingerprint;
    this.signature = values.signature ?? ValkyrieAlgorithms.Hs256;
    this.encryption = values.encryption ?? '';

    for (const [key, value] of Object.entries(values)) {
      if (!(key in this)) {
        this[key] = value;
      }
    }
  }
}

class ValkyrieSigningKey {
  constructor({
    tenantId,
    keyId,
    algorithm = ValkyrieAlgorithms.Hs256,
    keyMaterial,
    createdAt = new Date(),
    retiresAt = null,
    isActive = true
  }) {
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

  exportKeyMaterial() {
    return Buffer.from(this.keyMaterial);
  }

  withActive(isActive) {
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

class InMemoryTenantSigningKeyStore {
  constructor({ clock } = {}) {
    this.clock = clock ?? new SystemValkyrieClock();
    this.keys = new Map();
  }

  async getActiveKey(tenantId) {
    validateTenant(tenantId);

    const now = this.clock.utcNow();
    const keys = this.keys.get(tenantId) ?? [];
    const active = keys
      .filter((key) => key.isActive && (!key.retiresAt || key.retiresAt > now))
      .sort((left, right) => right.createdAt.getTime() - left.createdAt.getTime())[0];

    return active ?? this.rotate(tenantId);
  }

  async findKey(tenantId, keyId) {
    validateTenant(tenantId);
    if (!keyId) {
      return null;
    }

    return (this.keys.get(tenantId) ?? []).find((key) => key.keyId === keyId) ?? null;
  }

  async rotate(tenantId, request = {}) {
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

class InMemoryRefreshTokenStore {
  constructor() {
    this.recordsByHash = new Map();
    this.hashById = new Map();
  }

  async store(record) {
    this.recordsByHash.set(record.tokenHash, cloneRefreshTokenRecord(record));
    this.hashById.set(record.refreshTokenId, record.tokenHash);
  }

  async findByHash(tokenHash) {
    const record = this.recordsByHash.get(tokenHash);
    return record ? cloneRefreshTokenRecord(record) : null;
  }

  async markConsumed(refreshTokenId, consumedAt, replacementRefreshTokenId) {
    const hash = this.hashById.get(refreshTokenId);
    if (!hash || !this.recordsByHash.has(hash)) {
      return null;
    }

    const updated = {
      ...this.recordsByHash.get(hash),
      consumedAt: new Date(consumedAt),
      replacedByRefreshTokenId: replacementRefreshTokenId
    };

    this.recordsByHash.set(hash, updated);
    return cloneRefreshTokenRecord(updated);
  }

  async revoke(refreshTokenId, revokedAt, reason) {
    const hash = this.hashById.get(refreshTokenId);
    if (!hash || !this.recordsByHash.has(hash)) {
      return;
    }

    this.recordsByHash.set(hash, {
      ...this.recordsByHash.get(hash),
      revokedAt: new Date(revokedAt),
      revocationReason: reason
    });
  }

  async revokeFamily(tenantId, familyId, revokedAt, reason) {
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

class InMemoryTokenBlacklist {
  constructor() {
    this.entries = new Map();
  }

  async isRevoked(tokenId, now = new Date()) {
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

  async revoke(tokenId, expiresAt, reason = 'Revoked') {
    this.entries.set(tokenId, {
      expiresAt: new Date(expiresAt),
      reason
    });
  }
}

class NullValkyrieAuditSink {
  async write() {}
}

class InMemoryValkyrieAuditSink {
  constructor() {
    this.events = [];
  }

  async write(auditEvent) {
    this.events.push({ ...auditEvent });
  }
}

class SystemValkyrieClock {
  utcNow() {
    return new Date();
  }
}

class ValkyrieAuthorizationService {
  authorize(validation, requirement = {}) {
    if (!validation?.succeeded) {
      return false;
    }

    if (requirement.tenantId && validation.tenantId !== requirement.tenantId) {
      return false;
    }

    if (requirement.subject && validation.subject !== requirement.subject) {
      return false;
    }

    return includesAll(validation.roles ?? [], requirement.allRoles ?? []) &&
      includesAny(validation.roles ?? [], requirement.anyRoles ?? []) &&
      includesAll(validation.permissions ?? [], requirement.allPermissions ?? []) &&
      includesAny(validation.permissions ?? [], requirement.anyPermissions ?? []);
  }
}

class ValkyrieJwtService {
  constructor(issuerOrOptions = 'ValkyrieJwt', maybeOptions = {}) {
    const options = typeof issuerOrOptions === 'string'
      ? { ...maybeOptions, issuer: issuerOrOptions }
      : { ...issuerOrOptions };

    this.options = normalizeOptions(options);
    this.clock = this.options.clock;
    this.keyStore = this.options.stores?.keyStore ?? new InMemoryTenantSigningKeyStore({ clock: this.clock });
    this.refreshTokenStore = this.options.stores?.refreshTokenStore ?? new InMemoryRefreshTokenStore();
    this.blacklist = this.options.stores?.blacklist ?? new InMemoryTokenBlacklist();
    this.auditSink = this.options.stores?.auditSink ?? new NullValkyrieAuditSink();
  }

  async generate(tenantOrRequest, subject, body) {
    if (typeof tenantOrRequest === 'object' && tenantOrRequest !== null && !(tenantOrRequest instanceof String)) {
      return this.generateFromRequest(tenantOrRequest);
    }

    return this.generateFromBody(tenantOrRequest, subject, body ?? new ValkyrieJwtBody());
  }

  async generateAsync(...args) {
    return this.generate(...args);
  }

  async validate(token, parameters = {}) {
    if (!token || typeof token !== 'string') {
      return this.reject('Token cannot be empty.');
    }

    const parts = token.split('.');
    if (parts.length === 3) {
      return this.validateSignedToken(parts, parameters);
    }

    if (parts.length === 5) {
      return this.validateEncryptedToken(parts, parameters);
    }

    return this.reject('Token must be compact JWS or compact JWE.');
  }

  async validateBody(token, parameters = {}) {
    const validation = await this.validate(token, parameters);
    if (!validation.succeeded) {
      return {
        succeeded: false,
        failureReason: validation.failureReason,
        validation,
        body: null
      };
    }

    return {
      succeeded: true,
      failureReason: null,
      validation,
      body: bodyFromPayload(JSON.parse(validation.rawPayloadJson))
    };
  }

  async decryptBody(token, key) {
    if (key) {
      const signingKey = key instanceof ValkyrieSigningKey
        ? key
        : new ValkyrieSigningKey(key);
      return bodyFromPayload(JSON.parse(readPayloadWithKey(token, signingKey)));
    }

    const result = await this.validateBody(token);
    if (!result.succeeded) {
      throw new Error(result.failureReason ?? 'Token body could not be decrypted.');
    }

    return result.body;
  }

  async refresh(refreshToken, fingerprint = null) {
    if (!this.options.issueRefreshTokens) {
      return refreshFail('Refresh token issuance is disabled.');
    }

    if (!refreshToken || typeof refreshToken !== 'string') {
      return refreshFail('Refresh token cannot be empty.');
    }

    const tokenHash = createFingerprint(refreshToken);
    const record = await this.refreshTokenStore.findByHash(tokenHash);
    if (!record) {
      return refreshFail('Refresh token was not found.');
    }

    const now = this.clock.utcNow();
    if (record.revokedAt) {
      return refreshFail('Refresh token was revoked.');
    }

    if (record.consumedAt) {
      await this.refreshTokenStore.revokeFamily(
        record.tenantId,
        record.familyId,
        now,
        'Refresh token replay detected.'
      );

      await this.audit('refresh-token.replay-detected', record.tenantId, record.subject, record.refreshTokenId, {
        familyId: record.familyId
      });

      return refreshFail('Refresh token replay detected; token family revoked.');
    }

    if (record.expiresAt <= now) {
      return refreshFail('Refresh token is expired.');
    }

    if (record.fingerprintHash || this.options.requireFingerprint) {
      if (!fingerprint) {
        return refreshFail('Refresh token fingerprint is required.');
      }

      if (record.fingerprintHash !== createFingerprint(fingerprint)) {
        return refreshFail('Refresh token fingerprint does not match.');
      }
    }

    const request = {
      tenantId: record.tenantId,
      subject: record.subject,
      audiences: record.audiences,
      roles: record.roles,
      permissions: record.permissions,
      claims: record.claims,
      fingerprint
    };

    const tokens = await this.generateFromRequest(request, record.familyId);
    await this.refreshTokenStore.markConsumed(record.refreshTokenId, now, tokens.refreshTokenId);
    await this.audit('refresh-token.rotated', record.tenantId, record.subject, record.refreshTokenId, {
      familyId: record.familyId,
      replacementRefreshTokenId: tokens.refreshTokenId
    });

    return {
      succeeded: true,
      failureReason: null,
      tokens
    };
  }

  async revokeRefreshToken(refreshToken, reason = 'Revoked') {
    if (!refreshToken) {
      return;
    }

    const tokenHash = createFingerprint(refreshToken);
    const record = await this.refreshTokenStore.findByHash(tokenHash);
    if (!record) {
      return;
    }

    await this.refreshTokenStore.revoke(record.refreshTokenId, this.clock.utcNow(), reason);
    await this.audit('refresh-token.revoked', record.tenantId, record.subject, record.refreshTokenId, { reason });
  }

  async revokeAccessToken(accessToken, fingerprint = null, reason = 'Revoked') {
    const validation = await this.validate(accessToken, {
      fingerprint,
      skipBlacklist: true
    });

    if (!validation.succeeded) {
      return validation;
    }

    await this.blacklist.revoke(validation.tokenId, validation.expiresAt, reason);
    await this.audit('access-token.revoked', validation.tenantId, validation.subject, validation.tokenId, { reason });
    return validation;
  }

  async rotateSigningKey(tenantId, request = {}) {
    const key = await this.keyStore.rotate(tenantId, request);
    await this.audit('key.rotated', tenantId, null, null, {
      kid: key.keyId,
      algorithm: key.algorithm
    });
    return key;
  }

  async rotateSigningKeyAsync(...args) {
    return this.rotateSigningKey(...args);
  }

  async generateFromRequest(request, refreshTokenFamilyId = null) {
    validateRequest(request, this.options.requireFingerprint);

    const now = this.clock.utcNow();
    const accessExpiresAt = addSeconds(now, this.options.accessTokenLifetimeSeconds);
    const accessTokenId = randomUUID().replaceAll('-', '');
    const key = await this.keyStore.getActiveKey(request.tenantId);
    const payload = buildPayloadFromRequest(request, this.options.issuer, accessTokenId, now, accessExpiresAt);
    const accessToken = this.createAccessTokenFromPayload(
      payload,
      key,
      request.tenantId,
      this.options.tokenProtection,
      this.options.contentEncryptionAlgorithm
    );

    const pair = await this.createTokenPair({
      accessToken,
      accessTokenId,
      accessExpiresAt,
      tenantId: request.tenantId,
      subject: request.subject,
      key,
      fingerprint: request.fingerprint,
      refreshTokenFamilyId,
      refreshPayload: {
        audiences: normalizeArray(request.audiences),
        roles: normalizeArray(request.roles),
        permissions: normalizeArray(request.permissions),
        claims: clonePlainObject(request.claims ?? {})
      }
    });

    await this.audit('token.issued', request.tenantId, request.subject, accessTokenId, {
      kid: key.keyId,
      protection: this.options.tokenProtection
    });

    return pair;
  }

  async generateFromBody(tenantId, subject, body, refreshTokenFamilyId = null) {
    validateBodyRequest(tenantId, subject, body, this.options.requireFingerprint);

    const tokenBody = body instanceof ValkyrieJwtBody ? body : new ValkyrieJwtBody(body);
    tokenBody.signature = (tokenBody.signature ?? '').trim();
    tokenBody.encryption = (tokenBody.encryption ?? '').trim();
    const protection = resolveProtection(tokenBody);
    const now = this.clock.utcNow();
    const accessExpiresAt = addSeconds(now, this.options.accessTokenLifetimeSeconds);
    const accessTokenId = randomUUID().replaceAll('-', '');
    const key = await this.getKeyForBody(tenantId, tokenBody, protection);

    prepareBody(tokenBody, {
      issuer: this.options.issuer,
      tenantId,
      subject,
      tokenId: accessTokenId,
      issuedAt: now,
      expiresAt: accessExpiresAt
    });

    const payload = bodyToPayload(tokenBody);
    const accessToken = this.createAccessTokenFromPayload(
      payload,
      key,
      tenantId,
      protection,
      tokenBody.encryption
    );

    const pair = await this.createTokenPair({
      accessToken,
      accessTokenId,
      accessExpiresAt,
      tenantId,
      subject,
      key,
      fingerprint: tokenBody.fingerprint,
      refreshTokenFamilyId,
      refreshPayload: {
        audiences: normalizeArray(tokenBody.audiences),
        roles: normalizeArray(tokenBody.roles),
        permissions: normalizeArray(tokenBody.permissions),
        claims: extractCustomClaims(payload)
      }
    });

    await this.audit('token.issued', tenantId, subject, accessTokenId, {
      kid: key.keyId,
      signature: tokenBody.signature,
      encryption: tokenBody.encryption
    });

    return pair;
  }

  async createTokenPair({
    accessToken,
    accessTokenId,
    accessExpiresAt,
    tenantId,
    subject,
    key,
    fingerprint,
    refreshTokenFamilyId,
    refreshPayload
  }) {
    let refreshToken = null;
    let refreshTokenId = null;
    let refreshTokenExpiresAt = null;

    if (this.options.issueRefreshTokens) {
      const now = this.clock.utcNow();
      refreshToken = createRandomToken(this.options.refreshTokenBytes);
      refreshTokenId = randomUUID().replaceAll('-', '');
      refreshTokenExpiresAt = addSeconds(now, this.options.refreshTokenLifetimeSeconds);

      await this.refreshTokenStore.store({
        refreshTokenId,
        familyId: refreshTokenFamilyId ?? randomUUID().replaceAll('-', ''),
        tenantId,
        subject,
        tokenHash: createFingerprint(refreshToken),
        fingerprintHash: fingerprint ? createFingerprint(fingerprint) : null,
        createdAt: now,
        expiresAt: refreshTokenExpiresAt,
        audiences: refreshPayload.audiences,
        roles: refreshPayload.roles,
        permissions: refreshPayload.permissions,
        claims: refreshPayload.claims,
        consumedAt: null,
        replacedByRefreshTokenId: null,
        revokedAt: null,
        revocationReason: null
      });
    }

    return {
      accessToken,
      accessTokenId,
      accessTokenExpiresAt: accessExpiresAt,
      refreshToken,
      refreshTokenId,
      refreshTokenExpiresAt,
      tenantId,
      subject,
      keyId: key.keyId
    };
  }

  async getKeyForBody(tenantId, body, protection) {
    let key = await this.keyStore.getActiveKey(tenantId);
    if (
      (protection === ValkyrieTokenProtection.Signed || protection === ValkyrieTokenProtection.SignedAndEncrypted) &&
      key.algorithm !== body.signature
    ) {
      key = await this.keyStore.rotate(tenantId, { algorithm: body.signature });
    }

    return key;
  }

  createAccessTokenFromPayload(payload, key, tenantId, protection, encryption) {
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

  async validateSignedToken(parts, parameters) {
    let header;
    let payload;
    try {
      header = parseSegment(parts[0], 'header');
      payload = parseSegment(parts[1], 'payload');
    } catch {
      return this.reject('Token is not valid base64url JSON.');
    }

    const algorithm = stringClaim(header.alg);
    const keyId = stringClaim(header.kid);
    const tenantId = stringClaim(payload.tid);
    const subject = stringClaim(payload.sub);
    const tokenId = stringClaim(payload.jti);

    if (!algorithm || !isSupportedAlgorithm(algorithm)) {
      return this.reject('Token algorithm is missing or unsupported.', tenantId, subject, tokenId);
    }

    if (!keyId) {
      return this.reject('Token key id is missing.', tenantId, subject, tokenId);
    }

    if (!tenantId) {
      return this.reject('Token tenant is missing.', null, subject, tokenId);
    }

    if (parameters.expectedTenantId && tenantId !== parameters.expectedTenantId) {
      return this.reject('Token tenant does not match the expected tenant.', tenantId, subject, tokenId);
    }

    const key = await this.keyStore.findKey(tenantId, keyId);
    if (!key) {
      return this.reject('Signing key was not found for this tenant.', tenantId, subject, tokenId);
    }

    if (key.algorithm !== algorithm) {
      return this.reject('Token algorithm does not match signing key.', tenantId, subject, tokenId);
    }

    const expectedSignature = sign(Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8'), key);
    let actualSignature;
    try {
      actualSignature = Buffer.from(parts[2], 'base64url');
    } catch {
      return this.reject('Token signature is not valid base64url.', tenantId, subject, tokenId);
    }

    if (!fixedEquals(expectedSignature, actualSignature)) {
      return this.reject('Token signature is invalid.', tenantId, subject, tokenId);
    }

    return this.validatePayload(payload, keyId, key, parameters);
  }

  async validateEncryptedToken(parts, parameters) {
    let header;
    try {
      header = parseSegment(parts[0], 'header');
    } catch {
      return this.reject('Token is not valid base64url JSON.');
    }

    const algorithm = stringClaim(header.alg);
    const keyId = stringClaim(header.kid);
    const encryption = stringClaim(header.enc);
    const tenantId = stringClaim(header.tid);
    const contentType = stringClaim(header.cty);

    if (algorithm !== jweDirectAlgorithm) {
      return this.reject('Encrypted token key management algorithm is missing or unsupported.', tenantId);
    }

    if (!encryption || !isSupportedEncryption(encryption)) {
      return this.reject('Encrypted token content encryption algorithm is missing or unsupported.', tenantId);
    }

    if (!keyId) {
      return this.reject('Token key id is missing.', tenantId);
    }

    if (!tenantId) {
      return this.reject('Encrypted token tenant is missing.');
    }

    if (parameters.expectedTenantId && tenantId !== parameters.expectedTenantId) {
      return this.reject('Token tenant does not match the expected tenant.', tenantId);
    }

    const key = await this.keyStore.findKey(tenantId, keyId);
    if (!key) {
      return this.reject('Signing key was not found for this tenant.', tenantId);
    }

    if (parts[1].length > 0) {
      return this.reject('Encrypted token uses an unsupported key management mode.', tenantId);
    }

    let plaintext;
    try {
      plaintext = decryptA256Gcm({
        nonce: Buffer.from(parts[2], 'base64url'),
        ciphertext: Buffer.from(parts[3], 'base64url'),
        tag: Buffer.from(parts[4], 'base64url'),
        key,
        associatedData: Buffer.from(parts[0], 'ascii')
      });
    } catch {
      return this.reject('Token decryption failed.', tenantId);
    }

    if (contentType) {
      if (contentType !== nestedJwtContentType) {
        return this.reject('Encrypted token content type is unsupported.', tenantId);
      }

      const nestedResult = await this.validateSignedToken(plaintext.toString('utf8').split('.'), parameters);
      if (nestedResult.succeeded && nestedResult.tenantId !== tenantId) {
        return this.reject('Encrypted token tenant does not match nested token.', tenantId, nestedResult.subject, nestedResult.tokenId);
      }

      return nestedResult;
    }

    try {
      return this.validatePayload(JSON.parse(plaintext.toString('utf8')), keyId, key, parameters);
    } catch {
      return this.reject('Encrypted token payload is not valid JSON.', tenantId);
    }
  }

  async validatePayload(payload, keyId, key, parameters) {
    const tenantId = stringClaim(payload.tid);
    const subject = stringClaim(payload.sub);
    const tokenId = stringClaim(payload.jti);

    if (!tenantId) {
      return this.reject('Token tenant is missing.', null, subject, tokenId);
    }

    if (tenantId !== key.tenantId) {
      return this.reject('Token tenant does not match signing key.', tenantId, subject, tokenId);
    }

    if (parameters.expectedTenantId && tenantId !== parameters.expectedTenantId) {
      return this.reject('Token tenant does not match the expected tenant.', tenantId, subject, tokenId);
    }

    const now = this.clock.utcNow();
    if (key.retiresAt && key.retiresAt <= now) {
      return this.reject('Signing key is retired.', tenantId, subject, tokenId);
    }

    if (stringClaim(payload.iss) !== this.options.issuer) {
      return this.reject('Token issuer is invalid.', tenantId, subject, tokenId);
    }

    const expiresAt = unixDate(payload.exp);
    if (!expiresAt || now > addSeconds(expiresAt, this.options.clockSkewSeconds)) {
      return this.reject('Token is expired.', tenantId, subject, tokenId);
    }

    const notBefore = unixDate(payload.nbf);
    if (notBefore && addSeconds(now, this.options.clockSkewSeconds) < notBefore) {
      return this.reject('Token is not active yet.', tenantId, subject, tokenId);
    }

    const audiences = stringValues(payload.aud);
    if (parameters.expectedAudience && !audiences.includes(parameters.expectedAudience)) {
      return this.reject('Token audience does not match.', tenantId, subject, tokenId);
    }

    const fingerprintHash = stringClaim(payload.fp);
    if (fingerprintHash || this.options.requireFingerprint) {
      if (!parameters.fingerprint) {
        return this.reject('Token fingerprint is required.', tenantId, subject, tokenId);
      }

      if (fingerprintHash !== createFingerprint(parameters.fingerprint)) {
        return this.reject('Token fingerprint does not match.', tenantId, subject, tokenId);
      }
    }

    if (!tokenId) {
      return this.reject('Token id is missing.', tenantId, subject);
    }

    if (!parameters.skipBlacklist && await this.blacklist.isRevoked(tokenId, now)) {
      return this.reject('Token was revoked.', tenantId, subject, tokenId);
    }

    const roles = stringValues(payload.roles);
    const permissions = stringValues(payload.permissions);
    const claims = extractClaims(payload);
    const result = {
      succeeded: true,
      failureReason: null,
      tokenId,
      tenantId,
      subject,
      keyId,
      expiresAt,
      audiences,
      roles,
      permissions,
      claims,
      rawPayloadJson: JSON.stringify(payload),
      body: bodyFromPayload(payload)
    };

    await this.audit('token.validated', tenantId, subject, tokenId, { kid: keyId });
    return result;
  }

  async reject(reason, tenantId = null, subject = null, tokenId = null) {
    await this.audit('token.rejected', tenantId, subject, tokenId, { reason });
    return {
      succeeded: false,
      failureReason: reason
    };
  }

  async audit(name, tenantId, subject, tokenId, data) {
    await this.auditSink.write({
      name,
      tenantId,
      subject,
      tokenId,
      occurredAt: this.clock.utcNow(),
      data
    });
  }
}

function createSignedToken(payload, key) {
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

function createEncryptedToken(plaintext, key, tenantId, encryption, contentType) {
  const header = {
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

function readPayloadWithKey(token, key) {
  const parts = token.split('.');
  if (parts.length === 3) {
    return readSignedPayloadWithKey(parts, key);
  }

  if (parts.length === 5) {
    return readEncryptedPayloadWithKey(parts, key);
  }

  throw new Error('Token must be compact JWS or compact JWE.');
}

function readSignedPayloadWithKey(parts, key) {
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

function readEncryptedPayloadWithKey(parts, key) {
  const header = parseSegment(parts[0], 'header');
  if (header.alg !== jweDirectAlgorithm) {
    throw new Error('Encrypted token key management algorithm is unsupported.');
  }

  if (!isSupportedEncryption(header.enc)) {
    throw new Error('Encrypted token content encryption algorithm is unsupported.');
  }

  if (header.kid && header.kid !== key.keyId) {
    throw new Error('Encrypted token key id does not match the provided key.');
  }

  if (header.tid && header.tid !== key.tenantId) {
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

  if (header.cty === nestedJwtContentType) {
    return readSignedPayloadWithKey(plaintext.toString('utf8').split('.'), key);
  }

  if (header.cty) {
    throw new Error('Encrypted token content type is unsupported.');
  }

  return plaintext.toString('utf8');
}

function buildPayloadFromRequest(request, issuer, accessTokenId, issuedAt, expiresAt) {
  const payload = {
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
    if (!reservedClaims.includes(claim)) {
      payload[claim] = value;
    }
  }

  return payload;
}

function bodyToPayload(body) {
  const payload = {};

  for (const [key, value] of Object.entries(body)) {
    if (key === 'fingerprint' || value === undefined) {
      continue;
    }

    const jsonKey = jsonKeys[key] ?? key;
    payload[jsonKey] = value;
  }

  return payload;
}

function bodyFromPayload(payload) {
  const body = new ValkyrieJwtBody();
  for (const [key, value] of Object.entries(payload)) {
    const bodyKey = reverseJsonKeys.get(key) ?? key;
    body[bodyKey] = value;
  }

  body.audiences = normalizeArray(body.audiences);
  body.roles = normalizeArray(body.roles);
  body.permissions = normalizeArray(body.permissions);
  body.signature = body.signature ?? '';
  body.encryption = body.encryption ?? '';
  return body;
}

function prepareBody(body, values) {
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

function resolveProtection(body) {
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

function extractCustomClaims(payload) {
  const claims = {};
  for (const [key, value] of Object.entries(payload)) {
    if (!allReservedClaims.has(key)) {
      claims[key] = value;
    }
  }

  return claims;
}

function extractClaims(payload) {
  const claims = {};
  for (const [key, value] of Object.entries(payload)) {
    const values = stringValues(value);
    if (values.length > 0) {
      claims[key] = values;
    }
  }

  return claims;
}

function sign(data, key) {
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

function encryptA256Gcm({ plaintext, key, associatedData }) {
  const nonce = randomBytes(12);
  const encryptionKey = deriveA256GcmKey(key);
  const cipher = createCipheriv('aes-256-gcm', encryptionKey, nonce, { authTagLength: 16 });
  cipher.setAAD(associatedData);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { nonce, ciphertext, tag };
}

function decryptA256Gcm({ nonce, ciphertext, tag, key, associatedData }) {
  const encryptionKey = deriveA256GcmKey(key);
  const decipher = createDecipheriv('aes-256-gcm', encryptionKey, nonce, { authTagLength: 16 });
  decipher.setAAD(associatedData);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

function deriveA256GcmKey(key) {
  const purpose = Buffer.from(`ValkyrieJwt:${key.tenantId}:${key.keyId}:A256GCM`, 'utf8');
  return createHash('sha256').update(Buffer.concat([key.keyMaterial, purpose])).digest();
}

function createFingerprint(value) {
  if (typeof value !== 'string' && !Buffer.isBuffer(value) && !(value instanceof Uint8Array)) {
    throw new TypeError('Fingerprint input must be a string, Buffer, or Uint8Array.');
  }

  return base64Url(createHash('sha256').update(value).digest());
}

function createRandomFingerprint(bytes = 32) {
  if (!Number.isInteger(bytes) || bytes < 16) {
    throw new RangeError('Fingerprint entropy must use at least 16 random bytes.');
  }

  return randomBytes(bytes).toString('base64url');
}

function createRandomToken(bytes) {
  return randomBytes(bytes).toString('base64url');
}

function decodeToken(token) {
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

function assertTokenShape(token) {
  const decoded = decodeToken(token);
  const payload = decoded.payload;

  for (const claim of ['iss', 'sub', 'exp', 'jti', 'tid']) {
    if (payload[claim] === undefined || payload[claim] === null || payload[claim] === '') {
      throw new Error(`JWT payload is missing '${claim}'.`);
    }
  }

  return decoded;
}

function parseSegment(segment, name) {
  try {
    return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
  } catch {
    throw new Error(`JWT ${name} is not valid base64url JSON.`);
  }
}

function base64Url(input) {
  return Buffer.from(input).toString('base64url');
}

function normalizeOptions(options) {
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
    refreshTokenBytes: refreshTokenBytes(options.refreshTokenBytes ?? 64),
    tokenProtection: options.tokenProtection ?? ValkyrieTokenProtection.Signed,
    contentEncryptionAlgorithm: options.contentEncryptionAlgorithm ?? ValkyrieEncryptionAlgorithms.A256Gcm,
    stores: options.stores,
    clock: options.clock ?? new SystemValkyrieClock()
  };
}

function secondsFromMs(value) {
  return value === undefined ? undefined : value / 1000;
}

function positiveSeconds(value, name) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    throw new RangeError(`${name} must be positive.`);
  }

  return value;
}

function nonNegativeSeconds(value, name) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw new RangeError(`${name} cannot be negative.`);
  }

  return value;
}

function refreshTokenBytes(value) {
  if (!Number.isInteger(value) || value < 32) {
    throw new RangeError('Refresh tokens should use at least 32 random bytes.');
  }

  return value;
}

function validateRequest(request, requireFingerprint) {
  validateTenant(request.tenantId);
  if (!request.subject || typeof request.subject !== 'string') {
    throw new Error('Subject cannot be empty.');
  }

  if (requireFingerprint && !request.fingerprint) {
    throw new Error('Fingerprint is required by options.');
  }
}

function validateBodyRequest(tenantId, subject, body, requireFingerprint) {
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

function validateTenant(tenantId) {
  if (!tenantId || typeof tenantId !== 'string') {
    throw new Error('Tenant id cannot be empty.');
  }
}

function normalizeArray(values) {
  if (values === undefined || values === null) {
    return [];
  }

  const array = Array.isArray(values) ? values : [values];
  return [...new Set(
    array
      .filter((value) => typeof value === 'string' && value.trim())
      .map((value) => value.trim())
  )];
}

function stringValues(value) {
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

function stringClaim(value) {
  return typeof value === 'string' ? value : null;
}

function unixDate(value) {
  return typeof value === 'number' && Number.isFinite(value)
    ? new Date(value * 1000)
    : null;
}

function toUnixSeconds(date) {
  return Math.floor(new Date(date).getTime() / 1000);
}

function addSeconds(date, seconds) {
  return new Date(new Date(date).getTime() + seconds * 1000);
}

function isSupportedAlgorithm(algorithm) {
  return Object.values(ValkyrieAlgorithms).includes(algorithm);
}

function isSupportedEncryption(encryption) {
  return Object.values(ValkyrieEncryptionAlgorithms).includes(encryption);
}

function fixedEquals(left, right) {
  return left.length === right.length && timingSafeEqual(left, right);
}

function toBuffer(value, name) {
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

function includesAll(source, required) {
  return (required ?? []).every((value) => source.includes(value));
}

function includesAny(source, required) {
  return !required || required.length === 0 || required.some((value) => source.includes(value));
}

function clonePlainObject(value) {
  return JSON.parse(JSON.stringify(value ?? {}));
}

function cloneRefreshTokenRecord(record) {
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

function refreshFail(failureReason) {
  return {
    succeeded: false,
    failureReason,
    tokens: null
  };
}

class RedisTenantSigningKeyStore {
  constructor(redis, options = {}) {
    this.redis = redis;
    this.clock = options.clock ?? new SystemValkyrieClock();
    this.prefix = normalizedPrefix(options.keyPrefix ?? 'valkyrie:jwt');
  }

  async getActiveKey(tenantId) {
    validateTenant(tenantId);
    const keys = await this.readKeys(tenantId);
    const now = this.clock.utcNow();
    const active = keys
      .map(redisKeyDocumentToKey)
      .filter((key) => key.isActive && (!key.retiresAt || key.retiresAt > now))
      .sort((left, right) => right.createdAt.getTime() - left.createdAt.getTime())[0];

    return active ?? this.rotate(tenantId);
  }

  async findKey(tenantId, keyId) {
    validateTenant(tenantId);
    const keys = await this.readKeys(tenantId);
    const document = keys.find((key) => key.keyId === keyId);
    return document ? redisKeyDocumentToKey(document) : null;
  }

  async rotate(tenantId, request = {}) {
    validateTenant(tenantId);
    const algorithm = request.algorithm ?? ValkyrieAlgorithms.Hs256;
    if (!isSupportedAlgorithm(algorithm)) {
      throw new Error(`Algorithm '${algorithm}' is not supported.`);
    }

    const keys = (await this.readKeys(tenantId)).map((key) => ({ ...key, isActive: false }));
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

  async readKeys(tenantId) {
    const value = await redisGet(this.redis, this.tenantKeysKey(tenantId));
    return value ? JSON.parse(String(value)) : [];
  }

  tenantKeysKey(tenantId) {
    return `${this.prefix}:keys:${tenantId}`;
  }
}

class RedisRefreshTokenStore {
  constructor(redis, options = {}) {
    this.redis = redis;
    this.prefix = normalizedPrefix(options.keyPrefix ?? 'valkyrie:jwt');
  }

  async store(record) {
    await this.storeDocument(refreshRecordToDocument(record));
  }

  async findByHash(tokenHash) {
    const document = await this.findDocumentByHash(tokenHash);
    return document ? refreshDocumentToRecord(document) : null;
  }

  async markConsumed(refreshTokenId, consumedAt, replacementRefreshTokenId) {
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

  async revoke(refreshTokenId, revokedAt, reason) {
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

  async revokeFamily(tenantId, familyId, revokedAt, reason) {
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

  async findDocumentById(refreshTokenId) {
    const hash = await redisGet(this.redis, this.refreshHashByIdKey(refreshTokenId));
    return hash ? this.findDocumentByHash(String(hash)) : null;
  }

  async findDocumentByHash(tokenHash) {
    const value = await redisGet(this.redis, this.refreshByHashKey(tokenHash));
    return value ? JSON.parse(String(value)) : null;
  }

  async storeDocument(document) {
    const ttlSeconds = Math.ceil((new Date(document.expiresAt).getTime() - Date.now()) / 1000);
    if (ttlSeconds <= 0) {
      return;
    }

    await redisSet(this.redis, this.refreshByHashKey(document.tokenHash), JSON.stringify(document), ttlSeconds);
    await redisSet(this.redis, this.refreshHashByIdKey(document.refreshTokenId), document.tokenHash, ttlSeconds);
    await redisSAdd(this.redis, this.refreshFamilyKey(document.tenantId, document.familyId), document.refreshTokenId);
    await redisExpire(this.redis, this.refreshFamilyKey(document.tenantId, document.familyId), ttlSeconds);
  }

  refreshByHashKey(tokenHash) {
    return `${this.prefix}:refresh:hash:${tokenHash}`;
  }

  refreshHashByIdKey(refreshTokenId) {
    return `${this.prefix}:refresh:id:${refreshTokenId}`;
  }

  refreshFamilyKey(tenantId, familyId) {
    return `${this.prefix}:refresh:family:${tenantId}:${familyId}`;
  }
}

class RedisTokenBlacklist {
  constructor(redis, options = {}) {
    this.redis = redis;
    this.prefix = normalizedPrefix(options.keyPrefix ?? 'valkyrie:jwt');
  }

  async isRevoked(tokenId) {
    return redisExists(this.redis, this.blacklistKey(tokenId));
  }

  async revoke(tokenId, expiresAt, reason = 'Revoked') {
    const ttlSeconds = Math.ceil((new Date(expiresAt).getTime() - Date.now()) / 1000);
    if (ttlSeconds > 0) {
      await redisSet(this.redis, this.blacklistKey(tokenId), reason, ttlSeconds);
    }
  }

  blacklistKey(tokenId) {
    return `${this.prefix}:blacklist:${tokenId}`;
  }
}

class RedisValkyrieAuditSink {
  constructor(redis, options = {}) {
    this.redis = redis;
    this.streamName = options.auditStreamName ?? 'valkyrie:jwt:audit';
  }

  async write(auditEvent) {
    const entry = {
      name: auditEvent.name,
      tenantId: auditEvent.tenantId ?? '',
      subject: auditEvent.subject ?? '',
      tokenId: auditEvent.tokenId ?? '',
      occurredAt: auditEvent.occurredAt.toISOString(),
      data: JSON.stringify(auditEvent.data ?? {})
    };

    await redisXAdd(this.redis, this.streamName, entry);
  }
}

class MongoTenantSigningKeyStore {
  constructor(db, options = {}) {
    this.collection = db.collection(options.signingKeysCollectionName ?? 'valkyrie_signing_keys');
    this.clock = options.clock ?? new SystemValkyrieClock();
  }

  async getActiveKey(tenantId) {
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

  async findKey(tenantId, keyId) {
    validateTenant(tenantId);
    const document = await this.collection.findOne({ tenantId, keyId });
    return document ? mongoKeyDocumentToKey(document) : null;
  }

  async rotate(tenantId, request = {}) {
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

class MongoRefreshTokenStore {
  constructor(db, options = {}) {
    this.collection = db.collection(options.refreshTokensCollectionName ?? 'valkyrie_refresh_tokens');
  }

  async store(record) {
    const document = refreshRecordToDocument(record);
    document._id = document.refreshTokenId;
    await this.collection.replaceOne(
      { refreshTokenId: document.refreshTokenId },
      document,
      { upsert: true }
    );
  }

  async findByHash(tokenHash) {
    const document = await this.collection.findOne({ tokenHash });
    return document ? refreshDocumentToRecord(document) : null;
  }

  async markConsumed(refreshTokenId, consumedAt, replacementRefreshTokenId) {
    await this.collection.updateOne(
      { refreshTokenId },
      { $set: { consumedAt: new Date(consumedAt), replacedByRefreshTokenId: replacementRefreshTokenId } }
    );

    const document = await this.collection.findOne({ refreshTokenId });
    return document ? refreshDocumentToRecord(document) : null;
  }

  async revoke(refreshTokenId, revokedAt, reason) {
    await this.collection.updateOne(
      { refreshTokenId },
      { $set: { revokedAt: new Date(revokedAt), revocationReason: reason } }
    );
  }

  async revokeFamily(tenantId, familyId, revokedAt, reason) {
    await this.collection.updateMany(
      { tenantId, familyId, revokedAt: null },
      { $set: { revokedAt: new Date(revokedAt), revocationReason: reason } }
    );
  }
}

class MongoTokenBlacklist {
  constructor(db, options = {}) {
    this.collection = db.collection(options.blacklistCollectionName ?? 'valkyrie_blacklist');
  }

  async isRevoked(tokenId, now = new Date()) {
    return Boolean(await this.collection.findOne({ tokenId, expiresAt: { $gt: now } }));
  }

  async revoke(tokenId, expiresAt, reason = 'Revoked') {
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

class MongoValkyrieAuditSink {
  constructor(db, options = {}) {
    this.collection = db.collection(options.auditEventsCollectionName ?? 'valkyrie_audit_events');
  }

  async write(auditEvent) {
    await this.collection.insertOne({
      ...auditEvent,
      occurredAt: new Date(auditEvent.occurredAt)
    });
  }
}

function createMemoryStores() {
  return {
    keyStore: new InMemoryTenantSigningKeyStore(),
    refreshTokenStore: new InMemoryRefreshTokenStore(),
    blacklist: new InMemoryTokenBlacklist(),
    auditSink: new NullValkyrieAuditSink()
  };
}

function createRedisStores(redis, options = {}) {
  return {
    keyStore: new RedisTenantSigningKeyStore(redis, options),
    refreshTokenStore: new RedisRefreshTokenStore(redis, options),
    blacklist: new RedisTokenBlacklist(redis, options),
    auditSink: new RedisValkyrieAuditSink(redis, options)
  };
}

function createMongoStores(db, options = {}) {
  return {
    keyStore: new MongoTenantSigningKeyStore(db, options),
    refreshTokenStore: new MongoRefreshTokenStore(db, options),
    blacklist: new MongoTokenBlacklist(db, options),
    auditSink: new MongoValkyrieAuditSink(db, options)
  };
}

function keyToRedisDocument(key) {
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

function redisKeyDocumentToKey(document) {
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

function keyToMongoDocument(key) {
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

function mongoKeyDocumentToKey(document) {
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

function refreshRecordToDocument(record) {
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

function refreshDocumentToRecord(document) {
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

function parseClaimsJson(claimsJson) {
  if (!claimsJson) {
    return {};
  }

  try {
    return JSON.parse(claimsJson);
  } catch {
    return {};
  }
}

function normalizedPrefix(prefix) {
  return String(prefix || 'valkyrie:jwt').replace(/:+$/u, '');
}

async function redisGet(redis, key) {
  if (typeof redis.get === 'function') {
    return redis.get(key);
  }

  throw new Error('Redis client must expose get(key).');
}

async function redisSet(redis, key, value, ttlSeconds) {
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

async function redisSAdd(redis, key, value) {
  if (typeof redis.sAdd === 'function') {
    return redis.sAdd(key, value);
  }

  if (typeof redis.sadd === 'function') {
    return redis.sadd(key, value);
  }

  throw new Error('Redis client must expose sAdd(key, value) or sadd(key, value).');
}

async function redisSMembers(redis, key) {
  if (typeof redis.sMembers === 'function') {
    return redis.sMembers(key);
  }

  if (typeof redis.smembers === 'function') {
    return redis.smembers(key);
  }

  throw new Error('Redis client must expose sMembers(key) or smembers(key).');
}

async function redisExpire(redis, key, ttlSeconds) {
  if (typeof redis.expire === 'function') {
    return redis.expire(key, ttlSeconds);
  }

  throw new Error('Redis client must expose expire(key, seconds).');
}

async function redisExists(redis, key) {
  if (typeof redis.exists !== 'function') {
    throw new Error('Redis client must expose exists(key).');
  }

  const result = await redis.exists(key);
  return typeof result === 'number' ? result > 0 : Boolean(result);
}

async function redisXAdd(redis, streamName, entry) {
  if (typeof redis.xAdd === 'function') {
    return redis.xAdd(streamName, '*', entry);
  }

  if (typeof redis.xadd === 'function') {
    const args = Object.entries(entry).flatMap(([key, value]) => [key, String(value)]);
    return redis.xadd(streamName, '*', ...args);
  }

  return undefined;
}

module.exports = {
  InMemoryRefreshTokenStore,
  InMemoryTenantSigningKeyStore,
  InMemoryTokenBlacklist,
  InMemoryValkyrieAuditSink,
  MongoRefreshTokenStore,
  MongoTenantSigningKeyStore,
  MongoTokenBlacklist,
  MongoValkyrieAuditSink,
  NullValkyrieAuditSink,
  RedisRefreshTokenStore,
  RedisTenantSigningKeyStore,
  RedisTokenBlacklist,
  RedisValkyrieAuditSink,
  SystemValkyrieClock,
  ValkyrieAlgorithms,
  ValkyrieAuthorizationService,
  ValkyrieEncryptionAlgorithms,
  ValkyrieJwtBody,
  ValkyrieJwtService,
  ValkyrieSigningKey,
  ValkyrieTokenProtection,
  assertTokenShape,
  createFingerprint,
  createMemoryStores,
  createMongoStores,
  createRandomFingerprint,
  createRedisStores,
  decodeToken,
  reservedClaims
};
