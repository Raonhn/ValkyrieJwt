'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const test = require('node:test');
const {
  ValkyrieAlgorithms,
  ValkyrieEncryptionAlgorithms,
  ValkyrieJwtBody,
  ValkyrieJwtService,
  createMemoryStores
} = require('../index');

const interopProject = path.resolve(__dirname, '../../../tests/ValkyrieJwtInterop/ValkyrieJwtInterop.csproj');
const issuer = 'interop-issuer';
const tenantId = 'tenant-a';
const subject = 'user-1';
const audience = 'interop-api';
const fingerprint = 'interop-device';
const keyId = 'interop-key';
const keyMaterialBase64 = 'AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QA==';

test('C# generated signed token validates in TypeScript', async () => {
  const generated = runCsharp('generate', 'signed');
  const jwt = await createTypescriptInteropService();

  const validation = await jwt.validateBody(generated.accessToken, {
    expectedTenantId: tenantId,
    expectedAudience: audience,
    fingerprint
  });

  assert.equal(validation.succeeded, true, validation.failureReason);
  assert.equal(validation.body.subject, subject);
  assert.equal(validation.body.email, 'csharp@example.com');
  assert.equal(validation.body.plan, 'signed');
  assert.equal(validation.body.signature, ValkyrieAlgorithms.Hs256);
  assert.equal(validation.body.encryption, '');
});

test('C# generated encrypted token decrypts and validates in TypeScript', async () => {
  const generated = runCsharp('generate', 'encrypted');
  const jwt = await createTypescriptInteropService();

  const validation = await jwt.validateBody(generated.accessToken, {
    expectedTenantId: tenantId,
    expectedAudience: audience,
    fingerprint
  });

  assert.equal(generated.accessToken.split('.').length, 5);
  assert.equal(generated.accessToken.includes('csharp@example.com'), false);
  assert.equal(validation.succeeded, true, validation.failureReason);
  assert.equal(validation.body.email, 'csharp@example.com');
  assert.equal(validation.body.plan, 'encrypted');
  assert.equal(validation.body.signature, '');
  assert.equal(validation.body.encryption, ValkyrieEncryptionAlgorithms.A256Gcm);
});

test('C# generated signed-and-encrypted token validates in TypeScript', async () => {
  const generated = runCsharp('generate', 'signed-and-encrypted');
  const jwt = await createTypescriptInteropService();

  const validation = await jwt.validateBody(generated.accessToken, {
    expectedTenantId: tenantId,
    expectedAudience: audience,
    fingerprint
  });

  assert.equal(generated.accessToken.split('.').length, 5);
  assert.equal(validation.succeeded, true, validation.failureReason);
  assert.equal(validation.body.email, 'csharp@example.com');
  assert.equal(validation.body.plan, 'signed-and-encrypted');
  assert.equal(validation.body.signature, ValkyrieAlgorithms.Hs256);
  assert.equal(validation.body.encryption, ValkyrieEncryptionAlgorithms.A256Gcm);
});

test('TypeScript generated signed token validates in C#', async () => {
  const jwt = await createTypescriptInteropService();
  const tokens = await jwt.generate(tenantId, subject, new ValkyrieJwtBody({
    audiences: [audience],
    roles: ['admin'],
    permissions: ['interop:read'],
    fingerprint,
    signature: ValkyrieAlgorithms.Hs256,
    encryption: '',
    email: 'typescript@example.com',
    plan: 'signed'
  }));

  const validation = runCsharp('validate', tokens.accessToken);

  assert.equal(validation.succeeded, true, validation.failureReason);
  assert.equal(validation.tenantId, tenantId);
  assert.equal(validation.subject, subject);
  assert.equal(validation.email, 'typescript@example.com');
  assert.equal(validation.plan, 'signed');
  assert.equal(validation.signature, ValkyrieAlgorithms.Hs256);
  assert.equal(validation.encryption, '');
  assert.equal(validation.keyId, keyId);
});

test('TypeScript generated encrypted token validates in C#', async () => {
  const jwt = await createTypescriptInteropService();
  const tokens = await jwt.generate(tenantId, subject, new ValkyrieJwtBody({
    audiences: [audience],
    roles: ['admin'],
    permissions: ['interop:read'],
    fingerprint,
    signature: '',
    encryption: ValkyrieEncryptionAlgorithms.A256Gcm,
    email: 'typescript@example.com',
    plan: 'encrypted'
  }));

  const validation = runCsharp('validate', tokens.accessToken);

  assert.equal(tokens.accessToken.split('.').length, 5);
  assert.equal(tokens.accessToken.includes('typescript@example.com'), false);
  assert.equal(validation.succeeded, true, validation.failureReason);
  assert.equal(validation.email, 'typescript@example.com');
  assert.equal(validation.plan, 'encrypted');
  assert.equal(validation.signature, '');
  assert.equal(validation.encryption, ValkyrieEncryptionAlgorithms.A256Gcm);
  assert.equal(validation.keyId, keyId);
});

test('TypeScript generated signed-and-encrypted token validates in C#', async () => {
  const jwt = await createTypescriptInteropService();
  const tokens = await jwt.generate(tenantId, subject, new ValkyrieJwtBody({
    audiences: [audience],
    roles: ['admin'],
    permissions: ['interop:read'],
    fingerprint,
    signature: ValkyrieAlgorithms.Hs256,
    encryption: ValkyrieEncryptionAlgorithms.A256Gcm,
    email: 'typescript@example.com',
    plan: 'signed-and-encrypted'
  }));

  const validation = runCsharp('validate', tokens.accessToken);

  assert.equal(tokens.accessToken.split('.').length, 5);
  assert.equal(validation.succeeded, true, validation.failureReason);
  assert.equal(validation.email, 'typescript@example.com');
  assert.equal(validation.plan, 'signed-and-encrypted');
  assert.equal(validation.signature, ValkyrieAlgorithms.Hs256);
  assert.equal(validation.encryption, ValkyrieEncryptionAlgorithms.A256Gcm);
  assert.equal(validation.keyId, keyId);
});

async function createTypescriptInteropService() {
  const stores = createMemoryStores();
  await stores.keyStore.rotate(tenantId, {
    keyId,
    algorithm: ValkyrieAlgorithms.Hs256,
    keyMaterial: Buffer.from(keyMaterialBase64, 'base64')
  });

  return new ValkyrieJwtService(issuer, { stores });
}

function runCsharp(...args) {
  const result = spawnSync('dotnet', [
    'run',
    '--project',
    interopProject,
    '--configuration',
    'Release',
    '--',
    ...args
  ], {
    cwd: path.resolve(__dirname, '../../..'),
    encoding: 'utf8',
    env: {
      ...process.env,
      DOTNET_NOLOGO: '1',
      DOTNET_CLI_TELEMETRY_OPTOUT: '1'
    }
  });

  if (result.status !== 0) {
    throw new Error(`C# interop command failed.\nstdout:\n${result.stdout}\nstderr:\n${result.stderr}`);
  }

  try {
    return JSON.parse(result.stdout);
  } catch (error) {
    throw new Error(`C# interop command did not return JSON.\nstdout:\n${result.stdout}\nstderr:\n${result.stderr}`);
  }
}
