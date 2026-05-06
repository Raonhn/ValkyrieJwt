# Security Policy

ValkyrieJwt is an early-stage security-focused library. Please treat the default in-memory stores as development defaults, not production infrastructure.

## Responsibility and Risk

ValkyrieJwt is provided as-is under the MIT license. Security depends on how the application configures, stores, deploys and operates its keys, tokens, Redis/Mongo/database stores, cookies, clocks, secrets, network boundaries and authorization rules.

Using this library is the responsibility and risk of the application owner. The library owner/author is not responsible for misuse, insecure configuration, operational failures, application vulnerabilities, data loss, security incidents or breaches created by the way this library is used.

## Reporting a Vulnerability

Open a private advisory or contact the repository owner before publishing details. Include:

- Affected version or commit.
- Minimal reproduction.
- Expected impact.
- Suggested mitigation, if known.

## Production Guidance

- Store signing keys in a durable, access-controlled key store.
- Use distributed storage for refresh tokens and blacklist entries.
- Bind tokens to a secure, httpOnly, sameSite fingerprint cookie when possible.
- Rotate keys with a documented retirement policy.
- Audit token rejection and refresh replay events.
