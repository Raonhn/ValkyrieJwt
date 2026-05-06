export const ValkyrieAlgorithms = Object.freeze({
  Hs256: 'HS256',
  Hs384: 'HS384',
  Hs512: 'HS512'
} as const);

export const ValkyrieEncryptionAlgorithms = Object.freeze({
  A256Gcm: 'A256GCM'
} as const);

export const ValkyrieTokenProtection = Object.freeze({
  Signed: 'signed',
  Encrypted: 'encrypted',
  SignedAndEncrypted: 'signedAndEncrypted'
} as const);

export const reservedClaims = Object.freeze([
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
] as const);

export const allReservedClaims = new Set<string>([
  ...reservedClaims,
  'signature',
  'encryption'
]);

export const jsonKeys = Object.freeze({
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
} as const);

export const reverseJsonKeys = new Map<string, string>(
  Object.entries(jsonKeys).map(([key, value]) => [value, key])
);

export const nestedJwtContentType = 'JWT';
export const jweDirectAlgorithm = 'dir';
