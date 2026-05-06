import { randomUUID } from 'node:crypto';
import {
  jweDirectAlgorithm,
  nestedJwtContentType,
  ValkyrieTokenProtection
} from './constants';
import {
  bodyFromPayload,
  bodyToPayload,
  extractCustomClaims,
  prepareBody,
  resolveProtection,
  validateBodyRequest,
  ValkyrieJwtBody
} from './body';
import { decryptA256Gcm, fixedEquals, sign } from './crypto';
import { NullValkyrieAuditSink } from './audit';
import { InMemoryRefreshTokenStore, InMemoryTenantSigningKeyStore, InMemoryTokenBlacklist } from './stores/memory';
import { isSupportedAlgorithm, ValkyrieSigningKey } from './signing-key';
import { createAccessTokenFromPayload, readPayloadWithKey } from './token-codecs';
import type {
  NormalizedValkyrieJwtOptions,
  RefreshTokenRecord,
  ValkyrieAuditSink,
  ValkyrieBodyValidationResult,
  ValkyrieJwtOptions,
  ValkyrieKeyRotationRequest,
  ValkyrieRefreshResult,
  ValkyrieSigningKeyOptions,
  ValkyrieStores,
  ValkyrieTokenPair,
  ValkyrieTokenRequest,
  ValkyrieTokenValidationParameters,
  ValkyrieValidationResult
} from './types';
import {
  addSeconds,
  buildPayloadFromRequest,
  clonePlainObject,
  createFingerprint,
  createRandomToken,
  extractClaims,
  isSupportedEncryption,
  normalizeArray,
  normalizeOptions,
  parseSegment,
  refreshFail,
  stringClaim,
  stringValues,
  unixDate,
  validateRequest
} from './utils';

export class ValkyrieJwtService {
  private readonly options: NormalizedValkyrieJwtOptions;
  private readonly keyStore: Required<ValkyrieStores>['keyStore'];
  private readonly refreshTokenStore: Required<ValkyrieStores>['refreshTokenStore'];
  private readonly blacklist: Required<ValkyrieStores>['blacklist'];
  private readonly auditSink: ValkyrieAuditSink;

  constructor(issuer?: string, options?: Omit<ValkyrieJwtOptions, 'issuer'>);
  constructor(options?: ValkyrieJwtOptions);
  constructor(issuerOrOptions: string | ValkyrieJwtOptions = 'ValkyrieJwt', maybeOptions: Omit<ValkyrieJwtOptions, 'issuer'> = {}) {
    const options = typeof issuerOrOptions === 'string'
      ? { ...maybeOptions, issuer: issuerOrOptions }
      : { ...issuerOrOptions };

    this.options = normalizeOptions(options);
    this.keyStore = this.options.stores?.keyStore ?? new InMemoryTenantSigningKeyStore({ clock: this.options.clock });
    this.refreshTokenStore = this.options.stores?.refreshTokenStore ?? new InMemoryRefreshTokenStore();
    this.blacklist = this.options.stores?.blacklist ?? new InMemoryTokenBlacklist();
    this.auditSink = this.options.stores?.auditSink ?? new NullValkyrieAuditSink();
  }

  async generate(request: ValkyrieTokenRequest): Promise<ValkyrieTokenPair>;
  async generate<TBody extends ValkyrieJwtBody>(tenantId: string, subject: string, body: TBody): Promise<ValkyrieTokenPair>;
  async generate(
    tenantOrRequest: string | ValkyrieTokenRequest,
    subject?: string,
    body?: ValkyrieJwtBody
  ): Promise<ValkyrieTokenPair> {
    if (typeof tenantOrRequest === 'object' && tenantOrRequest !== null) {
      return this.generateFromRequest(tenantOrRequest);
    }

    return this.generateFromBody(tenantOrRequest, subject ?? '', body ?? new ValkyrieJwtBody());
  }

  async generateAsync(request: ValkyrieTokenRequest): Promise<ValkyrieTokenPair>;
  async generateAsync<TBody extends ValkyrieJwtBody>(tenantId: string, subject: string, body: TBody): Promise<ValkyrieTokenPair>;
  async generateAsync(
    tenantOrRequest: string | ValkyrieTokenRequest,
    subject?: string,
    body?: ValkyrieJwtBody
  ): Promise<ValkyrieTokenPair> {
    return typeof tenantOrRequest === 'object'
      ? this.generate(tenantOrRequest)
      : this.generate(tenantOrRequest, subject ?? '', body ?? new ValkyrieJwtBody());
  }

  async validate(token: string, parameters: ValkyrieTokenValidationParameters = {}): Promise<ValkyrieValidationResult> {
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

  async validateBody<TBody extends ValkyrieJwtBody = ValkyrieJwtBody>(
    token: string,
    parameters: ValkyrieTokenValidationParameters = {}
  ): Promise<ValkyrieBodyValidationResult<TBody>> {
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
      body: bodyFromPayload<TBody>(JSON.parse(validation.rawPayloadJson!))
    };
  }

  async decryptBody<TBody extends ValkyrieJwtBody = ValkyrieJwtBody>(
    token: string,
    key?: ValkyrieSigningKey | ValkyrieSigningKeyOptions
  ): Promise<TBody> {
    if (key) {
      const signingKey = key instanceof ValkyrieSigningKey
        ? key
        : new ValkyrieSigningKey(key);
      return bodyFromPayload<TBody>(JSON.parse(readPayloadWithKey(token, signingKey)));
    }

    const result = await this.validateBody<TBody>(token);
    if (!result.succeeded) {
      throw new Error(result.failureReason ?? 'Token body could not be decrypted.');
    }

    return result.body!;
  }

  async refresh(refreshToken: string, fingerprint: string | null = null): Promise<ValkyrieRefreshResult> {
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

    const now = this.options.clock.utcNow();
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

    const request: ValkyrieTokenRequest = {
      tenantId: record.tenantId,
      subject: record.subject,
      audiences: record.audiences,
      roles: record.roles,
      permissions: record.permissions,
      claims: record.claims,
      fingerprint
    };

    const tokens = await this.generateFromRequest(request, record.familyId);
    await this.refreshTokenStore.markConsumed(record.refreshTokenId, now, tokens.refreshTokenId!);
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

  async revokeRefreshToken(refreshToken: string, reason = 'Revoked'): Promise<void> {
    if (!refreshToken) {
      return;
    }

    const tokenHash = createFingerprint(refreshToken);
    const record = await this.refreshTokenStore.findByHash(tokenHash);
    if (!record) {
      return;
    }

    await this.refreshTokenStore.revoke(record.refreshTokenId, this.options.clock.utcNow(), reason);
    await this.audit('refresh-token.revoked', record.tenantId, record.subject, record.refreshTokenId, { reason });
  }

  async revokeAccessToken(accessToken: string, fingerprint: string | null = null, reason = 'Revoked'): Promise<ValkyrieValidationResult> {
    const validation = await this.validate(accessToken, {
      fingerprint,
      skipBlacklist: true
    });

    if (!validation.succeeded) {
      return validation;
    }

    await this.blacklist.revoke(validation.tokenId!, validation.expiresAt!, reason);
    await this.audit('access-token.revoked', validation.tenantId!, validation.subject ?? null, validation.tokenId!, { reason });
    return validation;
  }

  async rotateSigningKey(tenantId: string, request: ValkyrieKeyRotationRequest = {}): Promise<ValkyrieSigningKey> {
    const key = await this.keyStore.rotate(tenantId, request);
    await this.audit('key.rotated', tenantId, null, null, {
      kid: key.keyId,
      algorithm: key.algorithm
    });
    return key;
  }

  async rotateSigningKeyAsync(tenantId: string, request: ValkyrieKeyRotationRequest = {}): Promise<ValkyrieSigningKey> {
    return this.rotateSigningKey(tenantId, request);
  }

  private async generateFromRequest(
    request: ValkyrieTokenRequest,
    refreshTokenFamilyId: string | null = null
  ): Promise<ValkyrieTokenPair> {
    validateRequest(request, this.options.requireFingerprint);

    const now = this.options.clock.utcNow();
    const accessExpiresAt = addSeconds(now, this.options.accessTokenLifetimeSeconds);
    const accessTokenId = randomUUID().replaceAll('-', '');
    const key = await this.keyStore.getActiveKey(request.tenantId);
    const payload = buildPayloadFromRequest(request, this.options.issuer, accessTokenId, now, accessExpiresAt);
    const accessToken = createAccessTokenFromPayload(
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

  private async generateFromBody(
    tenantId: string,
    subject: string,
    body: ValkyrieJwtBody,
    refreshTokenFamilyId: string | null = null
  ): Promise<ValkyrieTokenPair> {
    validateBodyRequest(tenantId, subject, body, this.options.requireFingerprint);

    const tokenBody = body instanceof ValkyrieJwtBody ? body : new ValkyrieJwtBody(body);
    tokenBody.signature = (tokenBody.signature ?? '').trim() as never;
    tokenBody.encryption = (tokenBody.encryption ?? '').trim() as never;
    const protection = resolveProtection(tokenBody);
    const now = this.options.clock.utcNow();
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
    const accessToken = createAccessTokenFromPayload(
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

  private async createTokenPair(args: {
    accessToken: string;
    accessTokenId: string;
    accessExpiresAt: Date;
    tenantId: string;
    subject: string;
    key: ValkyrieSigningKey;
    fingerprint?: string | null;
    refreshTokenFamilyId: string | null;
    refreshPayload: {
      audiences: string[];
      roles: string[];
      permissions: string[];
      claims: Record<string, unknown>;
    };
  }): Promise<ValkyrieTokenPair> {
    let refreshToken: string | null = null;
    let refreshTokenId: string | null = null;
    let refreshTokenExpiresAt: Date | null = null;

    if (this.options.issueRefreshTokens) {
      const now = this.options.clock.utcNow();
      refreshToken = createRandomToken(this.options.refreshTokenBytes);
      refreshTokenId = randomUUID().replaceAll('-', '');
      refreshTokenExpiresAt = addSeconds(now, this.options.refreshTokenLifetimeSeconds);

      const record: RefreshTokenRecord = {
        refreshTokenId,
        familyId: args.refreshTokenFamilyId ?? randomUUID().replaceAll('-', ''),
        tenantId: args.tenantId,
        subject: args.subject,
        tokenHash: createFingerprint(refreshToken),
        fingerprintHash: args.fingerprint ? createFingerprint(args.fingerprint) : null,
        createdAt: now,
        expiresAt: refreshTokenExpiresAt,
        audiences: args.refreshPayload.audiences,
        roles: args.refreshPayload.roles,
        permissions: args.refreshPayload.permissions,
        claims: args.refreshPayload.claims,
        consumedAt: null,
        replacedByRefreshTokenId: null,
        revokedAt: null,
        revocationReason: null
      };

      await this.refreshTokenStore.store(record);
    }

    return {
      accessToken: args.accessToken,
      accessTokenId: args.accessTokenId,
      accessTokenExpiresAt: args.accessExpiresAt,
      refreshToken,
      refreshTokenId,
      refreshTokenExpiresAt,
      tenantId: args.tenantId,
      subject: args.subject,
      keyId: args.key.keyId
    };
  }

  private async getKeyForBody(
    tenantId: string,
    body: ValkyrieJwtBody,
    protection: string
  ): Promise<ValkyrieSigningKey> {
    let key = await this.keyStore.getActiveKey(tenantId);
    if (
      (protection === ValkyrieTokenProtection.Signed || protection === ValkyrieTokenProtection.SignedAndEncrypted) &&
      key.algorithm !== body.signature
    ) {
      key = await this.keyStore.rotate(tenantId, { algorithm: body.signature as never });
    }

    return key;
  }

  private async validateSignedToken(parts: string[], parameters: ValkyrieTokenValidationParameters): Promise<ValkyrieValidationResult> {
    let header: Record<string, unknown>;
    let payload: Record<string, unknown>;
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
    let actualSignature: Buffer;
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

  private async validateEncryptedToken(parts: string[], parameters: ValkyrieTokenValidationParameters): Promise<ValkyrieValidationResult> {
    let header: Record<string, unknown>;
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

    let plaintext: Buffer;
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
        return this.reject('Encrypted token tenant does not match nested token.', tenantId, nestedResult.subject ?? null, nestedResult.tokenId ?? null);
      }

      return nestedResult;
    }

    try {
      return this.validatePayload(JSON.parse(plaintext.toString('utf8')), keyId, key, parameters);
    } catch {
      return this.reject('Encrypted token payload is not valid JSON.', tenantId);
    }
  }

  private async validatePayload(
    payload: Record<string, unknown>,
    keyId: string,
    key: ValkyrieSigningKey,
    parameters: ValkyrieTokenValidationParameters
  ): Promise<ValkyrieValidationResult> {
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

    const now = this.options.clock.utcNow();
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
    const result: ValkyrieValidationResult = {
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

  private async reject(
    reason: string,
    tenantId: string | null = null,
    subject: string | null = null,
    tokenId: string | null = null
  ): Promise<ValkyrieValidationResult> {
    await this.audit('token.rejected', tenantId, subject, tokenId, { reason });
    return {
      succeeded: false,
      failureReason: reason
    };
  }

  private async audit(
    name: string,
    tenantId: string | null,
    subject: string | null,
    tokenId: string | null,
    data: Record<string, string | null | undefined>
  ): Promise<void> {
    await this.auditSink.write({
      name,
      tenantId,
      subject,
      tokenId,
      occurredAt: this.options.clock.utcNow(),
      data
    });
  }
}
