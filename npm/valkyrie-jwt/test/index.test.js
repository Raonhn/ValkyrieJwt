'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const {
  InMemoryValkyrieAuditSink,
  ValkyrieAlgorithms,
  ValkyrieAuthorizationService,
  ValkyrieEncryptionAlgorithms,
  ValkyrieJwtBody,
  ValkyrieJwtService,
  assertTokenShape,
  createFingerprint,
  createMemoryStores,
  createMongoStores,
  createRandomFingerprint,
  createRedisStores,
  decodeToken,
  reservedClaims
} = require('../index');

test('createFingerprint uses SHA-256 base64url', () => {
  assert.equal(createFingerprint('device-cookie'), 'AtR058GHuPG7NWNegw4ocLOJ10rJMviH1Xw3p98fR5k');
});

test('createRandomFingerprint creates URL-safe entropy', () => {
  const fingerprint = createRandomFingerprint();

  assert.match(fingerprint, /^[A-Za-z0-9_-]+$/);
  assert.ok(fingerprint.length >= 32);
});

test('decodeToken returns header and payload without validating signatures', () => {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT', kid: 'key-1' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({
    iss: 'tests',
    sub: 'user-1',
    exp: 1767225600,
    jti: 'token-1',
    tid: 'tenant-a'
  })).toString('base64url');
  const decoded = decodeToken(`${header}.${payload}.signature`);

  assert.equal(decoded.header.kid, 'key-1');
  assert.equal(decoded.payload.tid, 'tenant-a');
});

test('assertTokenShape rejects missing required claims', () => {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ sub: 'user-1' })).toString('base64url');

  assert.throws(() => assertTokenShape(`${header}.${payload}.signature`), /missing 'iss'/);
});

test('reservedClaims documents claims owned by the C# signer', () => {
  assert.ok(reservedClaims.includes('tid'));
  assert.ok(reservedClaims.includes('fp'));
});

test('ValkyrieJwtService generates and validates a signed backend token', async () => {
  const audit = new InMemoryValkyrieAuditSink();
  const jwt = new ValkyrieJwtService('tests', {
    stores: { auditSink: audit }
  });
  const fingerprint = 'device-cookie';
  const body = new ValkyrieJwtBody({
    audiences: ['orders-api'],
    roles: ['admin'],
    permissions: ['orders:write'],
    fingerprint,
    signature: ValkyrieAlgorithms.Hs512,
    encryption: '',
    email: 'dev@example.com'
  });

  const tokens = await jwt.generate('tenant-a', 'user-1', body);
  const validation = await jwt.validate(tokens.accessToken, {
    expectedTenantId: 'tenant-a',
    expectedAudience: 'orders-api',
    fingerprint
  });

  assert.equal(tokens.accessToken.split('.').length, 3);
  assert.equal(tokens.tenantId, 'tenant-a');
  assert.equal(validation.succeeded, true, validation.failureReason);
  assert.equal(validation.subject, 'user-1');
  assert.equal(validation.body.email, 'dev@example.com');
  assert.ok(validation.roles.includes('admin'));
  assert.ok(audit.events.some((event) => event.name === 'token.issued'));
});

test('ValkyrieJwtService encrypts sensitive body fields with A256GCM', async () => {
  const jwt = new ValkyrieJwtService('tests');
  const body = new ValkyrieJwtBody({
    audiences: ['billing-api'],
    signature: '',
    encryption: ValkyrieEncryptionAlgorithms.A256Gcm,
    document: 'sensitive-document'
  });

  const tokens = await jwt.generate('tenant-a', 'user-1', body);
  const validation = await jwt.validateBody(tokens.accessToken, {
    expectedTenantId: 'tenant-a',
    expectedAudience: 'billing-api'
  });
  const decrypted = await jwt.decryptBody(tokens.accessToken);

  assert.equal(tokens.accessToken.split('.').length, 5);
  assert.equal(tokens.accessToken.includes('sensitive-document'), false);
  assert.equal(validation.succeeded, true, validation.failureReason);
  assert.equal(validation.body.document, 'sensitive-document');
  assert.equal(decrypted.document, 'sensitive-document');
});

test('Refresh rotates tokens and replay revokes the family', async () => {
  const jwt = new ValkyrieJwtService('tests');
  const tokens = await jwt.generate({
    tenantId: 'tenant-a',
    subject: 'user-1',
    fingerprint: 'browser'
  });

  const rotated = await jwt.refresh(tokens.refreshToken, 'browser');
  const replay = await jwt.refresh(tokens.refreshToken, 'browser');
  const rotatedAfterReplay = await jwt.refresh(rotated.tokens.refreshToken, 'browser');

  assert.equal(rotated.succeeded, true, rotated.failureReason);
  assert.notEqual(rotated.tokens.refreshTokenId, tokens.refreshTokenId);
  assert.equal(replay.succeeded, false);
  assert.equal(replay.failureReason, 'Refresh token replay detected; token family revoked.');
  assert.equal(rotatedAfterReplay.succeeded, false);
  assert.equal(rotatedAfterReplay.failureReason, 'Refresh token was revoked.');
});

test('Revocation blacklists access tokens until expiration', async () => {
  const jwt = new ValkyrieJwtService('tests');
  const tokens = await jwt.generate({
    tenantId: 'tenant-a',
    subject: 'user-1'
  });

  const revocation = await jwt.revokeAccessToken(tokens.accessToken);
  const validation = await jwt.validate(tokens.accessToken);

  assert.equal(revocation.succeeded, true, revocation.failureReason);
  assert.equal(validation.succeeded, false);
  assert.equal(validation.failureReason, 'Token was revoked.');
});

test('Key rotation issues a new kid while old tokens remain valid', async () => {
  const jwt = new ValkyrieJwtService('tests');
  const before = await jwt.generate({
    tenantId: 'tenant-a',
    subject: 'user-1'
  });

  const key = await jwt.rotateSigningKey('tenant-a');
  const after = await jwt.generate({
    tenantId: 'tenant-a',
    subject: 'user-2'
  });

  const firstValidation = await jwt.validate(before.accessToken);
  const secondValidation = await jwt.validate(after.accessToken);

  assert.notEqual(before.keyId, after.keyId);
  assert.equal(after.keyId, key.keyId);
  assert.equal(firstValidation.succeeded, true, firstValidation.failureReason);
  assert.equal(secondValidation.succeeded, true, secondValidation.failureReason);
});

test('Authorization service checks tenant, roles and permissions', async () => {
  const jwt = new ValkyrieJwtService('tests');
  const authorization = new ValkyrieAuthorizationService();
  const tokens = await jwt.generate('tenant-a', 'user-1', new ValkyrieJwtBody({
    roles: ['admin'],
    permissions: ['orders:read', 'orders:write']
  }));

  const validation = await jwt.validate(tokens.accessToken);

  assert.equal(authorization.authorize(validation, {
    tenantId: 'tenant-a',
    allRoles: ['admin'],
    allPermissions: ['orders:read']
  }), true);
  assert.equal(authorization.authorize(validation, {
    tenantId: 'tenant-b',
    allRoles: ['admin']
  }), false);
});

test('Shared memory stores allow a second service instance to validate tokens', async () => {
  const stores = createMemoryStores();
  const issuer = new ValkyrieJwtService('tests', { stores });
  const validator = new ValkyrieJwtService('tests', { stores });

  const tokens = await issuer.generate({
    tenantId: 'tenant-a',
    subject: 'user-1'
  });
  const validation = await validator.validate(tokens.accessToken);

  assert.equal(validation.succeeded, true, validation.failureReason);
});

test('Redis store adapter works with an existing Redis-like client', async () => {
  const redis = createFakeRedis();
  const stores = createRedisStores(redis);
  const issuer = new ValkyrieJwtService('tests', { stores });
  const validator = new ValkyrieJwtService('tests', { stores });

  const tokens = await issuer.generate({
    tenantId: 'tenant-a',
    subject: 'user-1'
  });
  const validation = await validator.validate(tokens.accessToken);
  await validator.revokeAccessToken(tokens.accessToken);
  const revoked = await issuer.validate(tokens.accessToken);

  assert.equal(validation.succeeded, true, validation.failureReason);
  assert.equal(revoked.succeeded, false);
  assert.equal(revoked.failureReason, 'Token was revoked.');
});

test('Mongo store adapter works with an existing Mongo-like database', async () => {
  const db = createFakeMongoDb();
  const stores = createMongoStores(db);
  const issuer = new ValkyrieJwtService('tests', { stores });
  const validator = new ValkyrieJwtService('tests', { stores });

  const tokens = await issuer.generate({
    tenantId: 'tenant-a',
    subject: 'user-1'
  });
  const validation = await validator.validate(tokens.accessToken);
  const refreshed = await validator.refresh(tokens.refreshToken);

  assert.equal(validation.succeeded, true, validation.failureReason);
  assert.equal(refreshed.succeeded, true, refreshed.failureReason);
  assert.notEqual(refreshed.tokens.refreshTokenId, tokens.refreshTokenId);
});

function createFakeRedis() {
  const values = new Map();
  const sets = new Map();
  const streams = [];

  return {
    async get(key) {
      return values.get(key) ?? null;
    },
    async set(key, value) {
      values.set(key, value);
    },
    async sAdd(key, value) {
      if (!sets.has(key)) {
        sets.set(key, new Set());
      }

      sets.get(key).add(value);
    },
    async sMembers(key) {
      return [...(sets.get(key) ?? new Set())];
    },
    async expire() {},
    async exists(key) {
      return values.has(key) ? 1 : 0;
    },
    async xAdd(stream, id, entry) {
      streams.push({ stream, id, entry });
    }
  };
}

function createFakeMongoDb() {
  const collections = new Map();
  return {
    collection(name) {
      if (!collections.has(name)) {
        collections.set(name, createFakeMongoCollection());
      }

      return collections.get(name);
    }
  };
}

function createFakeMongoCollection() {
  const documents = [];
  return {
    async findOne(query) {
      return documents.find((document) => matchesMongo(document, query)) ?? null;
    },
    async insertOne(document) {
      documents.push(cloneMongo(document));
    },
    async replaceOne(query, document, options = {}) {
      const index = documents.findIndex((item) => matchesMongo(item, query));
      if (index >= 0) {
        documents[index] = cloneMongo(document);
      } else if (options.upsert) {
        documents.push(cloneMongo(document));
      }
    },
    async updateOne(query, update) {
      const document = documents.find((item) => matchesMongo(item, query));
      if (document) {
        Object.assign(document, update.$set ?? {});
      }
    },
    async updateMany(query, update) {
      for (const document of documents) {
        if (matchesMongo(document, query)) {
          Object.assign(document, update.$set ?? {});
        }
      }
    }
  };
}

function matchesMongo(document, query) {
  return Object.entries(query).every(([key, value]) => {
    if (key === '$or') {
      return value.some((item) => matchesMongo(document, item));
    }

    if (value && typeof value === 'object' && '$gt' in value) {
      return document[key] > value.$gt;
    }

    return document[key] === value;
  });
}

function cloneMongo(value) {
  return JSON.parse(JSON.stringify(value));
}
