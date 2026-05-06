using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ValkyrieJwt.Internal;

namespace ValkyrieJwt;

public sealed class ValkyrieJwtService
{
    private const string JweDirectAlgorithm = "dir";
    private const string NestedJwtContentType = "JWT";
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private static readonly HashSet<string> ReservedClaims = new(StringComparer.Ordinal)
    {
        "iss",
        "sub",
        "aud",
        "exp",
        "nbf",
        "iat",
        "jti",
        "tid",
        "roles",
        "permissions",
        "fp"
    };

    private readonly ValkyrieJwtOptions _options;
    private readonly ITenantSigningKeyStore _keyStore;
    private readonly IRefreshTokenStore _refreshTokenStore;
    private readonly ITokenBlacklist _blacklist;
    private readonly IValkyrieAuditSink _auditSink;
    private readonly IValkyrieClock _clock;

    public ValkyrieJwtService(
        string issuer,
        TimeSpan? accessTokenLifetime = null,
        TimeSpan? refreshTokenLifetime = null,
        TimeSpan? clockSkew = null,
        bool issueRefreshTokens = true,
        bool requireFingerprint = false,
        int refreshTokenBytes = 64,
        ValkyrieTokenProtection tokenProtection = ValkyrieTokenProtection.Signed,
        string? contentEncryptionAlgorithm = null)
        : this(new ValkyrieJwtOptions
        {
            Issuer = issuer,
            AccessTokenLifetime = accessTokenLifetime ?? TimeSpan.FromMinutes(15),
            RefreshTokenLifetime = refreshTokenLifetime ?? TimeSpan.FromDays(30),
            ClockSkew = clockSkew ?? TimeSpan.FromMinutes(1),
            IssueRefreshTokens = issueRefreshTokens,
            RequireFingerprint = requireFingerprint,
            RefreshTokenBytes = refreshTokenBytes,
            TokenProtection = tokenProtection,
            ContentEncryptionAlgorithm = contentEncryptionAlgorithm ?? ValkyrieEncryptionAlgorithms.A256Gcm
        })
    {
    }

    public ValkyrieJwtService(
        ValkyrieJwtOptions? options = null,
        ITenantSigningKeyStore? keyStore = null,
        IRefreshTokenStore? refreshTokenStore = null,
        ITokenBlacklist? blacklist = null,
        IValkyrieAuditSink? auditSink = null,
        IValkyrieClock? clock = null)
    {
        _options = options ?? new ValkyrieJwtOptions();
        _options.Validate();

        _clock = clock ?? new SystemValkyrieClock();
        _keyStore = keyStore ?? new InMemoryTenantSigningKeyStore(_clock);
        _refreshTokenStore = refreshTokenStore ?? new InMemoryRefreshTokenStore();
        _blacklist = blacklist ?? new InMemoryTokenBlacklist();
        _auditSink = auditSink ?? new NullValkyrieAuditSink();
    }

    public Task<ValkyrieTokenPair> GenerateAsync(
        ValkyrieTokenRequest request,
        CancellationToken cancellationToken = default)
    {
        return GenerateInternalAsync(request, refreshTokenFamilyId: null, cancellationToken);
    }

    public Task<ValkyrieTokenPair> GenerateAsync<TBody>(
        string tenantId,
        string subject,
        TBody body,
        CancellationToken cancellationToken = default)
        where TBody : ValkyrieJwtBody
    {
        return GenerateBodyInternalAsync(tenantId, subject, body, refreshTokenFamilyId: null, cancellationToken);
    }

    public async Task<ValkyrieValidationResult> ValidateAsync(
        string token,
        ValkyrieTokenValidationParameters? parameters = null,
        CancellationToken cancellationToken = default)
    {
        parameters ??= new ValkyrieTokenValidationParameters();

        if (string.IsNullOrWhiteSpace(token))
        {
            return await RejectAsync("Token cannot be empty.", null, null, null, cancellationToken);
        }

        string[] parts = token.Split('.');
        return parts.Length switch
        {
            3 => await ValidateSignedTokenAsync(parts, parameters, cancellationToken),
            5 => await ValidateEncryptedTokenAsync(parts, parameters, cancellationToken),
            _ => await RejectAsync("Token must be compact JWS or compact JWE.", null, null, null, cancellationToken)
        };
    }

    public async Task<ValkyrieBodyValidationResult<TBody>> ValidateAsync<TBody>(
        string token,
        ValkyrieTokenValidationParameters? parameters = null,
        CancellationToken cancellationToken = default)
        where TBody : ValkyrieJwtBody
    {
        ValkyrieValidationResult validation = await ValidateAsync(token, parameters, cancellationToken);
        if (!validation.Succeeded)
        {
            return ValkyrieBodyValidationResult<TBody>.Fail(validation.FailureReason ?? "Token validation failed.", validation);
        }

        if (validation.RawPayloadJson is null)
        {
            return ValkyrieBodyValidationResult<TBody>.Fail("Token payload was not available.", validation);
        }

        TBody? body = DeserializeBody<TBody>(validation.RawPayloadJson);
        return body is null
            ? ValkyrieBodyValidationResult<TBody>.Fail("Token payload could not be converted to the requested body type.", validation)
            : ValkyrieBodyValidationResult<TBody>.Success(body, validation);
    }

    public async Task<TBody> DecryptBodyAsync<TBody>(
        string token,
        CancellationToken cancellationToken = default)
        where TBody : ValkyrieJwtBody
    {
        ValkyrieBodyValidationResult<TBody> result = await ValidateAsync<TBody>(token, null, cancellationToken);
        if (!result.Succeeded || result.Body is null)
        {
            throw new InvalidOperationException(result.FailureReason ?? "Token body could not be decrypted.");
        }

        return result.Body;
    }

    public Task<TBody> DecryptBodyAsync<TBody>(
        string token,
        ValkyrieSigningKey key,
        CancellationToken cancellationToken = default)
        where TBody : ValkyrieJwtBody
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(DecryptBodyWithKey<TBody>(token, key));
    }

    public Task<TBody> DecryptBodyAsync<TBody>(
        string token,
        byte[] keyMaterial,
        string tenantId,
        string keyId,
        string algorithm = ValkyrieAlgorithms.Hs256,
        CancellationToken cancellationToken = default)
        where TBody : ValkyrieJwtBody
    {
        cancellationToken.ThrowIfCancellationRequested();
        var key = new ValkyrieSigningKey(tenantId, keyId, algorithm, keyMaterial, _clock.UtcNow);
        return Task.FromResult(DecryptBodyWithKey<TBody>(token, key));
    }

    private async Task<ValkyrieValidationResult> ValidateSignedTokenAsync(
        string[] parts,
        ValkyrieTokenValidationParameters parameters,
        CancellationToken cancellationToken)
    {
        JsonDocument header;
        JsonDocument payload;
        try
        {
            header = JsonDocument.Parse(Base64Url.Decode(parts[0]));
            payload = JsonDocument.Parse(Base64Url.Decode(parts[1]));
        }
        catch (Exception exception) when (exception is FormatException or JsonException)
        {
            return await RejectAsync("Token is not valid base64url JSON.", null, null, null, cancellationToken);
        }

        using (header)
        using (payload)
        {
            string? algorithm = GetString(header.RootElement, "alg");
            string? keyId = GetString(header.RootElement, "kid");
            string? tenantId = GetString(payload.RootElement, "tid");
            string? subject = GetString(payload.RootElement, "sub");
            string? tokenId = GetString(payload.RootElement, "jti");

            if (algorithm is null || !ValkyrieAlgorithms.IsSupported(algorithm))
            {
                return await RejectAsync("Token algorithm is missing or unsupported.", tenantId, subject, tokenId, cancellationToken);
            }

            if (keyId is null)
            {
                return await RejectAsync("Token key id is missing.", tenantId, subject, tokenId, cancellationToken);
            }

            if (tenantId is null)
            {
                return await RejectAsync("Token tenant is missing.", null, subject, tokenId, cancellationToken);
            }

            if (parameters.ExpectedTenantId is not null && tenantId != parameters.ExpectedTenantId)
            {
                return await RejectAsync("Token tenant does not match the expected tenant.", tenantId, subject, tokenId, cancellationToken);
            }

            ValkyrieSigningKey? key = await _keyStore.FindKeyAsync(tenantId, keyId, cancellationToken);
            if (key is null)
            {
                return await RejectAsync("Signing key was not found for this tenant.", tenantId, subject, tokenId, cancellationToken);
            }

            if (key.Algorithm != algorithm)
            {
                return await RejectAsync("Token algorithm does not match signing key.", tenantId, subject, tokenId, cancellationToken);
            }

            byte[] expectedSignature = CryptoUtilities.Sign(Encoding.UTF8.GetBytes($"{parts[0]}.{parts[1]}"), key);
            byte[] actualSignature;
            try
            {
                actualSignature = Base64Url.Decode(parts[2]);
            }
            catch (FormatException)
            {
                return await RejectAsync("Token signature is not valid base64url.", tenantId, subject, tokenId, cancellationToken);
            }

            if (!CryptoUtilities.FixedEquals(expectedSignature, actualSignature))
            {
                return await RejectAsync("Token signature is invalid.", tenantId, subject, tokenId, cancellationToken);
            }

            return await ValidatePayloadAsync(payload.RootElement, keyId, key, parameters, cancellationToken);
        }
    }

    private async Task<ValkyrieValidationResult> ValidateEncryptedTokenAsync(
        string[] parts,
        ValkyrieTokenValidationParameters parameters,
        CancellationToken cancellationToken)
    {
        JsonDocument header;
        try
        {
            header = JsonDocument.Parse(Base64Url.Decode(parts[0]));
        }
        catch (Exception exception) when (exception is FormatException or JsonException)
        {
            return await RejectAsync("Token is not valid base64url JSON.", null, null, null, cancellationToken);
        }

        using (header)
        {
            string? algorithm = GetString(header.RootElement, "alg");
            string? keyId = GetString(header.RootElement, "kid");
            string? encryption = GetString(header.RootElement, "enc");
            string? tenantId = GetString(header.RootElement, "tid");
            string? contentType = GetString(header.RootElement, "cty");

            if (algorithm != JweDirectAlgorithm)
            {
                return await RejectAsync("Encrypted token key management algorithm is missing or unsupported.", tenantId, null, null, cancellationToken);
            }

            if (encryption is null || !ValkyrieEncryptionAlgorithms.IsSupported(encryption))
            {
                return await RejectAsync("Encrypted token content encryption algorithm is missing or unsupported.", tenantId, null, null, cancellationToken);
            }

            if (keyId is null)
            {
                return await RejectAsync("Token key id is missing.", tenantId, null, null, cancellationToken);
            }

            if (tenantId is null)
            {
                return await RejectAsync("Encrypted token tenant is missing.", null, null, null, cancellationToken);
            }

            ValkyrieSigningKey? key = await _keyStore.FindKeyAsync(tenantId, keyId, cancellationToken);
            if (key is null)
            {
                return await RejectAsync("Signing key was not found for this tenant.", tenantId, null, null, cancellationToken);
            }

            if (parameters.ExpectedTenantId is not null && tenantId != parameters.ExpectedTenantId)
            {
                return await RejectAsync("Token tenant does not match the expected tenant.", tenantId, null, null, cancellationToken);
            }

            if (parts[1].Length > 0)
            {
                return await RejectAsync("Encrypted token uses an unsupported key management mode.", tenantId, null, null, cancellationToken);
            }

            byte[] plaintext;
            try
            {
                byte[] nonce = Base64Url.Decode(parts[2]);
                byte[] ciphertext = Base64Url.Decode(parts[3]);
                byte[] tag = Base64Url.Decode(parts[4]);
                byte[] associatedData = Encoding.ASCII.GetBytes(parts[0]);

                plaintext = CryptoUtilities.DecryptA256Gcm(nonce, ciphertext, tag, key, associatedData);
            }
            catch (Exception exception) when (exception is FormatException or CryptographicException)
            {
                return await RejectAsync("Token decryption failed.", tenantId, null, null, cancellationToken);
            }

            if (contentType is not null)
            {
                if (contentType != NestedJwtContentType)
                {
                    return await RejectAsync("Encrypted token content type is unsupported.", tenantId, null, null, cancellationToken);
                }

                string nestedToken = Encoding.UTF8.GetString(plaintext);
                string[] nestedParts = nestedToken.Split('.');
                if (nestedParts.Length != 3)
                {
                    return await RejectAsync("Encrypted token nested content is not a compact JWS.", tenantId, null, null, cancellationToken);
                }

                ValkyrieValidationResult nestedResult = await ValidateSignedTokenAsync(nestedParts, parameters, cancellationToken);
                if (nestedResult.Succeeded && nestedResult.TenantId != tenantId)
                {
                    return await RejectAsync("Encrypted token tenant does not match nested token.", tenantId, nestedResult.Subject, nestedResult.TokenId, cancellationToken);
                }

                return nestedResult;
            }

            JsonDocument payload;
            try
            {
                payload = JsonDocument.Parse(plaintext);
            }
            catch (JsonException)
            {
                return await RejectAsync("Encrypted token payload is not valid JSON.", tenantId, null, null, cancellationToken);
            }

            using (payload)
            {
                return await ValidatePayloadAsync(payload.RootElement, keyId, key, parameters, cancellationToken);
            }
        }
    }

    private async Task<ValkyrieValidationResult> ValidatePayloadAsync(
        JsonElement payload,
        string keyId,
        ValkyrieSigningKey key,
        ValkyrieTokenValidationParameters parameters,
        CancellationToken cancellationToken)
    {
        string? tenantId = GetString(payload, "tid");
        string? subject = GetString(payload, "sub");
        string? tokenId = GetString(payload, "jti");

        if (tenantId is null)
        {
            return await RejectAsync("Token tenant is missing.", null, subject, tokenId, cancellationToken);
        }

        if (tenantId != key.TenantId)
        {
            return await RejectAsync("Token tenant does not match signing key.", tenantId, subject, tokenId, cancellationToken);
        }

        if (parameters.ExpectedTenantId is not null && tenantId != parameters.ExpectedTenantId)
        {
            return await RejectAsync("Token tenant does not match the expected tenant.", tenantId, subject, tokenId, cancellationToken);
        }

        DateTimeOffset now = _clock.UtcNow;
        if (key.RetiresAt is not null && key.RetiresAt <= now)
        {
            return await RejectAsync("Signing key is retired.", tenantId, subject, tokenId, cancellationToken);
        }

        if (GetString(payload, "iss") != _options.Issuer)
        {
            return await RejectAsync("Token issuer is invalid.", tenantId, subject, tokenId, cancellationToken);
        }

        DateTimeOffset? expiresAt = GetUnixDate(payload, "exp");
        if (expiresAt is null || now > expiresAt.Value.Add(_options.ClockSkew))
        {
            return await RejectAsync("Token is expired.", tenantId, subject, tokenId, cancellationToken);
        }

        DateTimeOffset? notBefore = GetUnixDate(payload, "nbf");
        if (notBefore is not null && now.Add(_options.ClockSkew) < notBefore.Value)
        {
            return await RejectAsync("Token is not active yet.", tenantId, subject, tokenId, cancellationToken);
        }

        IReadOnlyCollection<string> audiences = GetStringValues(payload, "aud");
        if (parameters.ExpectedAudience is not null && !audiences.Contains(parameters.ExpectedAudience, StringComparer.Ordinal))
        {
            return await RejectAsync("Token audience does not match.", tenantId, subject, tokenId, cancellationToken);
        }

        string? fingerprintHash = GetString(payload, "fp");
        if (fingerprintHash is not null || _options.RequireFingerprint)
        {
            if (parameters.Fingerprint is null)
            {
                return await RejectAsync("Token fingerprint is required.", tenantId, subject, tokenId, cancellationToken);
            }

            if (fingerprintHash != CryptoUtilities.Sha256Base64Url(parameters.Fingerprint))
            {
                return await RejectAsync("Token fingerprint does not match.", tenantId, subject, tokenId, cancellationToken);
            }
        }

        if (tokenId is null)
        {
            return await RejectAsync("Token id is missing.", tenantId, subject, null, cancellationToken);
        }

        if (!parameters.SkipBlacklist && await _blacklist.IsRevokedAsync(tokenId, now, cancellationToken))
        {
            return await RejectAsync("Token was revoked.", tenantId, subject, tokenId, cancellationToken);
        }

        IReadOnlyCollection<string> roles = GetStringValues(payload, "roles");
        IReadOnlyCollection<string> permissions = GetStringValues(payload, "permissions");
        IReadOnlyDictionary<string, string[]> claims = ExtractClaims(payload);
        ClaimsPrincipal principal = BuildPrincipal(claims, roles, permissions);

        var result = new ValkyrieValidationResult
        {
            Succeeded = true,
            Principal = principal,
            TokenId = tokenId,
            TenantId = tenantId,
            Subject = subject,
            KeyId = keyId,
            ExpiresAt = expiresAt,
            Audiences = audiences,
            Roles = roles,
            Permissions = permissions,
            Claims = claims,
            RawPayloadJson = payload.GetRawText()
        };

        await AuditAsync(
            ValkyrieAuditEventNames.TokenValidated,
            tenantId,
            subject,
            tokenId,
            new Dictionary<string, string> { ["kid"] = keyId },
            cancellationToken);

        return result;
    }

    public async Task<ValkyrieRefreshResult> RefreshAsync(
        string refreshToken,
        string? fingerprint = null,
        CancellationToken cancellationToken = default)
    {
        if (!_options.IssueRefreshTokens)
        {
            return ValkyrieRefreshResult.Fail("Refresh token issuance is disabled.");
        }

        if (string.IsNullOrWhiteSpace(refreshToken))
        {
            return ValkyrieRefreshResult.Fail("Refresh token cannot be empty.");
        }

        string tokenHash = CryptoUtilities.Sha256Base64Url(refreshToken);
        RefreshTokenRecord? record = await _refreshTokenStore.FindByHashAsync(tokenHash, cancellationToken);
        if (record is null)
        {
            return ValkyrieRefreshResult.Fail("Refresh token was not found.");
        }

        DateTimeOffset now = _clock.UtcNow;
        if (record.RevokedAt is not null)
        {
            return ValkyrieRefreshResult.Fail("Refresh token was revoked.");
        }

        if (record.ConsumedAt is not null)
        {
            await _refreshTokenStore.RevokeFamilyAsync(
                record.TenantId,
                record.FamilyId,
                now,
                "Refresh token replay detected.",
                cancellationToken);

            await AuditAsync(
                ValkyrieAuditEventNames.RefreshTokenReplayDetected,
                record.TenantId,
                record.Subject,
                record.RefreshTokenId,
                new Dictionary<string, string> { ["familyId"] = record.FamilyId },
                cancellationToken);

            return ValkyrieRefreshResult.Fail("Refresh token replay detected; token family revoked.");
        }

        if (record.ExpiresAt <= now)
        {
            return ValkyrieRefreshResult.Fail("Refresh token is expired.");
        }

        if (record.FingerprintHash is not null || _options.RequireFingerprint)
        {
            if (fingerprint is null)
            {
                return ValkyrieRefreshResult.Fail("Refresh token fingerprint is required.");
            }

            if (record.FingerprintHash != CryptoUtilities.Sha256Base64Url(fingerprint))
            {
                return ValkyrieRefreshResult.Fail("Refresh token fingerprint does not match.");
            }
        }

        var request = new ValkyrieTokenRequest(record.TenantId, record.Subject)
        {
            Audiences = record.Audiences,
            Roles = record.Roles,
            Permissions = record.Permissions,
            Claims = record.Claims,
            Fingerprint = fingerprint
        };

        ValkyrieTokenPair tokens = await GenerateInternalAsync(request, record.FamilyId, cancellationToken);
        await _refreshTokenStore.MarkConsumedAsync(record.RefreshTokenId, now, tokens.RefreshTokenId!, cancellationToken);

        await AuditAsync(
            ValkyrieAuditEventNames.RefreshTokenRotated,
            record.TenantId,
            record.Subject,
            record.RefreshTokenId,
            new Dictionary<string, string>
            {
                ["familyId"] = record.FamilyId,
                ["replacementRefreshTokenId"] = tokens.RefreshTokenId!
            },
            cancellationToken);

        return ValkyrieRefreshResult.Success(tokens);
    }

    public async Task RevokeRefreshTokenAsync(
        string refreshToken,
        string reason,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(refreshToken))
        {
            return;
        }

        string tokenHash = CryptoUtilities.Sha256Base64Url(refreshToken);
        RefreshTokenRecord? record = await _refreshTokenStore.FindByHashAsync(tokenHash, cancellationToken);
        if (record is null)
        {
            return;
        }

        await _refreshTokenStore.RevokeAsync(record.RefreshTokenId, _clock.UtcNow, reason, cancellationToken);
        await AuditAsync(
            ValkyrieAuditEventNames.RefreshTokenRevoked,
            record.TenantId,
            record.Subject,
            record.RefreshTokenId,
            new Dictionary<string, string> { ["reason"] = reason },
            cancellationToken);
    }

    public async Task<ValkyrieValidationResult> RevokeAccessTokenAsync(
        string accessToken,
        string? fingerprint = null,
        string reason = "Revoked",
        CancellationToken cancellationToken = default)
    {
        ValkyrieValidationResult validation = await ValidateAsync(
            accessToken,
            new ValkyrieTokenValidationParameters
            {
                Fingerprint = fingerprint,
                SkipBlacklist = true
            },
            cancellationToken);

        if (!validation.Succeeded || validation.TokenId is null || validation.ExpiresAt is null)
        {
            return validation;
        }

        await _blacklist.RevokeAsync(validation.TokenId, validation.ExpiresAt.Value, reason, cancellationToken);
        await AuditAsync(
            ValkyrieAuditEventNames.AccessTokenRevoked,
            validation.TenantId,
            validation.Subject,
            validation.TokenId,
            new Dictionary<string, string> { ["reason"] = reason },
            cancellationToken);

        return validation;
    }

    public async Task<ValkyrieSigningKey> RotateSigningKeyAsync(
        string tenantId,
        ValkyrieKeyRotationRequest? request = null,
        CancellationToken cancellationToken = default)
    {
        ValkyrieSigningKey key = await _keyStore.RotateAsync(tenantId, request, cancellationToken);
        await AuditAsync(
            ValkyrieAuditEventNames.KeyRotated,
            tenantId,
            null,
            null,
            new Dictionary<string, string>
            {
                ["kid"] = key.KeyId,
                ["algorithm"] = key.Algorithm
            },
            cancellationToken);

        return key;
    }

    private async Task<ValkyrieTokenPair> GenerateInternalAsync(
        ValkyrieTokenRequest request,
        string? refreshTokenFamilyId,
        CancellationToken cancellationToken)
    {
        ValidateRequest(request);

        DateTimeOffset now = _clock.UtcNow;
        DateTimeOffset accessExpiresAt = now.Add(_options.AccessTokenLifetime);
        string accessTokenId = Guid.NewGuid().ToString("N");
        ValkyrieSigningKey key = await _keyStore.GetActiveKeyAsync(request.TenantId, cancellationToken);
        string accessToken = CreateAccessToken(request, key, accessTokenId, now, accessExpiresAt);

        string? refreshToken = null;
        string? refreshTokenId = null;
        DateTimeOffset? refreshExpiresAt = null;

        if (_options.IssueRefreshTokens)
        {
            refreshToken = CryptoUtilities.CreateRandomToken(_options.RefreshTokenBytes);
            refreshTokenId = Guid.NewGuid().ToString("N");
            refreshExpiresAt = now.Add(_options.RefreshTokenLifetime);

            var record = new RefreshTokenRecord(
                refreshTokenId,
                refreshTokenFamilyId ?? Guid.NewGuid().ToString("N"),
                request.TenantId,
                request.Subject,
                CryptoUtilities.Sha256Base64Url(refreshToken),
                request.Fingerprint is null ? null : CryptoUtilities.Sha256Base64Url(request.Fingerprint),
                now,
                refreshExpiresAt.Value)
            {
                Audiences = Normalize(request.Audiences),
                Roles = Normalize(request.Roles),
                Permissions = Normalize(request.Permissions),
                Claims = CopyClaims(request.Claims)
            };

            await _refreshTokenStore.StoreAsync(record, cancellationToken);
        }

        var pair = new ValkyrieTokenPair(
            accessToken,
            accessTokenId,
            accessExpiresAt,
            refreshToken,
            refreshTokenId,
            refreshExpiresAt,
            request.TenantId,
            request.Subject,
            key.KeyId);

        var auditData = new Dictionary<string, string>(request.AuditData, StringComparer.Ordinal)
        {
            ["kid"] = key.KeyId
        };

        if (refreshTokenId is not null)
        {
            auditData["refreshTokenId"] = refreshTokenId;
        }

        await AuditAsync(
            ValkyrieAuditEventNames.TokenIssued,
            request.TenantId,
            request.Subject,
            accessTokenId,
            auditData,
            cancellationToken);

        return pair;
    }

    private async Task<ValkyrieTokenPair> GenerateBodyInternalAsync<TBody>(
        string tenantId,
        string subject,
        TBody body,
        string? refreshTokenFamilyId,
        CancellationToken cancellationToken)
        where TBody : ValkyrieJwtBody
    {
        ValidateBodyRequest(tenantId, subject, body);

        DateTimeOffset now = _clock.UtcNow;
        DateTimeOffset accessExpiresAt = now.Add(_options.AccessTokenLifetime);
        string accessTokenId = Guid.NewGuid().ToString("N");

        PrepareBody(tenantId, subject, body, accessTokenId, now, accessExpiresAt);
        ValkyrieTokenProtection protection = ResolveProtection(body);
        ValkyrieSigningKey key = await GetKeyForBodyAsync(tenantId, body, protection, cancellationToken);
        Dictionary<string, object?> payload = BodyToPayload(body);
        string accessToken = CreateAccessToken(payload, key, tenantId, protection, body.Encryption);

        string? refreshToken = null;
        string? refreshTokenId = null;
        DateTimeOffset? refreshExpiresAt = null;

        if (_options.IssueRefreshTokens)
        {
            refreshToken = CryptoUtilities.CreateRandomToken(_options.RefreshTokenBytes);
            refreshTokenId = Guid.NewGuid().ToString("N");
            refreshExpiresAt = now.Add(_options.RefreshTokenLifetime);

            var record = new RefreshTokenRecord(
                refreshTokenId,
                refreshTokenFamilyId ?? Guid.NewGuid().ToString("N"),
                tenantId,
                subject,
                CryptoUtilities.Sha256Base64Url(refreshToken),
                body.Fingerprint is null ? null : CryptoUtilities.Sha256Base64Url(body.Fingerprint),
                now,
                refreshExpiresAt.Value)
            {
                Audiences = Normalize(body.Audiences),
                Roles = Normalize(body.Roles),
                Permissions = Normalize(body.Permissions),
                Claims = ExtractCustomBodyClaims(payload)
            };

            await _refreshTokenStore.StoreAsync(record, cancellationToken);
        }

        var pair = new ValkyrieTokenPair(
            accessToken,
            accessTokenId,
            accessExpiresAt,
            refreshToken,
            refreshTokenId,
            refreshExpiresAt,
            tenantId,
            subject,
            key.KeyId);

        await AuditAsync(
            ValkyrieAuditEventNames.TokenIssued,
            tenantId,
            subject,
            accessTokenId,
            new Dictionary<string, string>
            {
                ["kid"] = key.KeyId,
                ["signature"] = body.Signature,
                ["encryption"] = body.Encryption
            },
            cancellationToken);

        return pair;
    }

    private string CreateAccessToken(
        ValkyrieTokenRequest request,
        ValkyrieSigningKey key,
        string accessTokenId,
        DateTimeOffset issuedAt,
        DateTimeOffset expiresAt)
    {
        Dictionary<string, object?> payload = BuildPayload(request, accessTokenId, issuedAt, expiresAt);

        return _options.TokenProtection switch
        {
            ValkyrieTokenProtection.Signed => CreateSignedToken(payload, key),
            ValkyrieTokenProtection.Encrypted => CreateEncryptedToken(
                JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions),
                key,
                request.TenantId,
                _options.ContentEncryptionAlgorithm,
                contentType: null),
            ValkyrieTokenProtection.SignedAndEncrypted => CreateEncryptedToken(
                Encoding.UTF8.GetBytes(CreateSignedToken(payload, key)),
                key,
                request.TenantId,
                _options.ContentEncryptionAlgorithm,
                contentType: NestedJwtContentType),
            _ => throw new NotSupportedException($"Token protection mode '{_options.TokenProtection}' is not supported.")
        };
    }

    private string CreateAccessToken(
        Dictionary<string, object?> payload,
        ValkyrieSigningKey key,
        string tenantId,
        ValkyrieTokenProtection protection,
        string encryption)
    {
        return protection switch
        {
            ValkyrieTokenProtection.Signed => CreateSignedToken(payload, key),
            ValkyrieTokenProtection.Encrypted => CreateEncryptedToken(
                JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions),
                key,
                tenantId,
                encryption,
                contentType: null),
            ValkyrieTokenProtection.SignedAndEncrypted => CreateEncryptedToken(
                Encoding.UTF8.GetBytes(CreateSignedToken(payload, key)),
                key,
                tenantId,
                encryption,
                contentType: NestedJwtContentType),
            _ => throw new NotSupportedException($"Token protection mode '{protection}' is not supported.")
        };
    }

    private Dictionary<string, object?> BuildPayload(
        ValkyrieTokenRequest request,
        string accessTokenId,
        DateTimeOffset issuedAt,
        DateTimeOffset expiresAt)
    {
        var payload = new Dictionary<string, object?>
        {
            ["iss"] = _options.Issuer,
            ["sub"] = request.Subject,
            ["iat"] = UnixTime.ToSeconds(issuedAt),
            ["nbf"] = UnixTime.ToSeconds(issuedAt),
            ["exp"] = UnixTime.ToSeconds(expiresAt),
            ["jti"] = accessTokenId,
            ["tid"] = request.TenantId
        };

        string[] audiences = Normalize(request.Audiences);
        if (audiences.Length == 1)
        {
            payload["aud"] = audiences[0];
        }
        else if (audiences.Length > 1)
        {
            payload["aud"] = audiences;
        }

        string[] roles = Normalize(request.Roles);
        string[] permissions = Normalize(request.Permissions);
        if (roles.Length > 0)
        {
            payload["roles"] = roles;
        }

        if (permissions.Length > 0)
        {
            payload["permissions"] = permissions;
        }

        if (request.Fingerprint is not null)
        {
            payload["fp"] = CryptoUtilities.Sha256Base64Url(request.Fingerprint);
        }

        foreach ((string claim, object? value) in request.Claims)
        {
            if (!ReservedClaims.Contains(claim))
            {
                payload[claim] = value;
            }
        }

        return payload;
    }

    private string CreateSignedToken(Dictionary<string, object?> payload, ValkyrieSigningKey key)
    {
        var header = new Dictionary<string, object?>
        {
            ["typ"] = "JWT",
            ["alg"] = key.Algorithm,
            ["kid"] = key.KeyId
        };

        string encodedHeader = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(header, JsonOptions));
        string encodedPayload = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions));
        string signingInput = $"{encodedHeader}.{encodedPayload}";
        byte[] signature = CryptoUtilities.Sign(Encoding.UTF8.GetBytes(signingInput), key);
        return $"{signingInput}.{Base64Url.Encode(signature)}";
    }

    private string CreateEncryptedToken(
        byte[] plaintext,
        ValkyrieSigningKey key,
        string tenantId,
        string encryption,
        string? contentType)
    {
        var header = new Dictionary<string, object?>
        {
            ["typ"] = "JWT",
            ["alg"] = JweDirectAlgorithm,
            ["enc"] = encryption,
            ["kid"] = key.KeyId,
            ["tid"] = tenantId
        };

        if (contentType is not null)
        {
            header["cty"] = contentType;
        }

        string encodedHeader = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(header, JsonOptions));
        byte[] associatedData = Encoding.ASCII.GetBytes(encodedHeader);
        CryptoUtilities.AesGcmEncryptionResult encrypted = CryptoUtilities.EncryptA256Gcm(plaintext, key, associatedData);

        return string.Join(
            ".",
            encodedHeader,
            string.Empty,
            Base64Url.Encode(encrypted.Nonce),
            Base64Url.Encode(encrypted.Ciphertext),
            Base64Url.Encode(encrypted.Tag));
    }

    private static ClaimsPrincipal BuildPrincipal(
        IReadOnlyDictionary<string, string[]> claims,
        IReadOnlyCollection<string> roles,
        IReadOnlyCollection<string> permissions)
    {
        var identity = new ClaimsIdentity("ValkyrieJwt", "sub", ClaimTypes.Role);

        foreach ((string type, string[] values) in claims)
        {
            if (type is "roles" or "permissions")
            {
                continue;
            }

            foreach (string value in values)
            {
                identity.AddClaim(new Claim(type, value));
            }
        }

        foreach (string role in roles)
        {
            identity.AddClaim(new Claim(ClaimTypes.Role, role));
        }

        foreach (string permission in permissions)
        {
            identity.AddClaim(new Claim("permission", permission));
        }

        return new ClaimsPrincipal(identity);
    }

    private static IReadOnlyDictionary<string, string[]> ExtractClaims(JsonElement payload)
    {
        var claims = new Dictionary<string, string[]>(StringComparer.Ordinal);
        foreach (JsonProperty property in payload.EnumerateObject())
        {
            string[] values = ExtractValues(property.Value);
            if (values.Length > 0)
            {
                claims[property.Name] = values;
            }
        }

        return claims;
    }

    private static string[] ExtractValues(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Array)
        {
            return element.EnumerateArray()
                .Select(ToClaimValue)
                .Where(value => value is not null)
                .Select(value => value!)
                .ToArray();
        }

        string? single = ToClaimValue(element);
        return single is null ? Array.Empty<string>() : new[] { single };
    }

    private static string? ToClaimValue(JsonElement element)
    {
        return element.ValueKind switch
        {
            JsonValueKind.String => element.GetString(),
            JsonValueKind.Number => element.GetRawText(),
            JsonValueKind.True => bool.TrueString,
            JsonValueKind.False => bool.FalseString,
            _ => null
        };
    }

    private static string? GetString(JsonElement payload, string propertyName)
    {
        return payload.TryGetProperty(propertyName, out JsonElement value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
    }

    private static DateTimeOffset? GetUnixDate(JsonElement payload, string propertyName)
    {
        if (!payload.TryGetProperty(propertyName, out JsonElement value) || value.ValueKind != JsonValueKind.Number)
        {
            return null;
        }

        return value.TryGetInt64(out long unixSeconds) ? UnixTime.FromSeconds(unixSeconds) : null;
    }

    private static IReadOnlyCollection<string> GetStringValues(JsonElement payload, string propertyName)
    {
        if (!payload.TryGetProperty(propertyName, out JsonElement value))
        {
            return Array.Empty<string>();
        }

        return ExtractValues(value);
    }

    private static string[] Normalize(IReadOnlyCollection<string> values)
    {
        return values
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .Select(value => value.Trim())
            .Distinct(StringComparer.Ordinal)
            .ToArray();
    }

    private static IReadOnlyDictionary<string, object?> CopyClaims(IReadOnlyDictionary<string, object?> claims)
    {
        return claims.ToDictionary(item => item.Key, item => item.Value, StringComparer.Ordinal);
    }

    private static TBody? DeserializeBody<TBody>(string payloadJson)
        where TBody : ValkyrieJwtBody
    {
        try
        {
            return JsonSerializer.Deserialize<TBody>(payloadJson, JsonOptions);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static TBody DecryptBodyWithKey<TBody>(string token, ValkyrieSigningKey key)
        where TBody : ValkyrieJwtBody
    {
        string[] parts = token.Split('.');
        string payloadJson = parts.Length switch
        {
            3 => ReadSignedPayloadWithKey(parts, key),
            5 => ReadEncryptedPayloadWithKey(parts, key),
            _ => throw new InvalidOperationException("Token must be compact JWS or compact JWE.")
        };

        TBody? body = DeserializeBody<TBody>(payloadJson);
        return body ?? throw new InvalidOperationException("Token payload could not be converted to the requested body type.");
    }

    private static string ReadSignedPayloadWithKey(string[] parts, ValkyrieSigningKey key)
    {
        using JsonDocument header = JsonDocument.Parse(Base64Url.Decode(parts[0]));
        string? algorithm = GetString(header.RootElement, "alg");
        string? keyId = GetString(header.RootElement, "kid");

        if (algorithm != key.Algorithm)
        {
            throw new InvalidOperationException("Token algorithm does not match the provided key.");
        }

        if (keyId is not null && keyId != key.KeyId)
        {
            throw new InvalidOperationException("Token key id does not match the provided key.");
        }

        byte[] expectedSignature = CryptoUtilities.Sign(Encoding.UTF8.GetBytes($"{parts[0]}.{parts[1]}"), key);
        byte[] actualSignature = Base64Url.Decode(parts[2]);
        if (!CryptoUtilities.FixedEquals(expectedSignature, actualSignature))
        {
            throw new InvalidOperationException("Token signature is invalid for the provided key.");
        }

        return Base64Url.DecodeString(parts[1]);
    }

    private static string ReadEncryptedPayloadWithKey(string[] parts, ValkyrieSigningKey key)
    {
        using JsonDocument header = JsonDocument.Parse(Base64Url.Decode(parts[0]));
        string? algorithm = GetString(header.RootElement, "alg");
        string? encryption = GetString(header.RootElement, "enc");
        string? keyId = GetString(header.RootElement, "kid");
        string? tenantId = GetString(header.RootElement, "tid");
        string? contentType = GetString(header.RootElement, "cty");

        if (algorithm != JweDirectAlgorithm)
        {
            throw new InvalidOperationException("Encrypted token key management algorithm is unsupported.");
        }

        if (encryption is null || !ValkyrieEncryptionAlgorithms.IsSupported(encryption))
        {
            throw new InvalidOperationException("Encrypted token content encryption algorithm is unsupported.");
        }

        if (keyId is not null && keyId != key.KeyId)
        {
            throw new InvalidOperationException("Encrypted token key id does not match the provided key.");
        }

        if (tenantId is not null && tenantId != key.TenantId)
        {
            throw new InvalidOperationException("Encrypted token tenant does not match the provided key.");
        }

        if (parts[1].Length > 0)
        {
            throw new InvalidOperationException("Encrypted token uses an unsupported key management mode.");
        }

        byte[] associatedData = Encoding.ASCII.GetBytes(parts[0]);
        byte[] plaintext = CryptoUtilities.DecryptA256Gcm(
            Base64Url.Decode(parts[2]),
            Base64Url.Decode(parts[3]),
            Base64Url.Decode(parts[4]),
            key,
            associatedData);

        if (contentType == NestedJwtContentType)
        {
            return ReadSignedPayloadWithKey(Encoding.UTF8.GetString(plaintext).Split('.'), key);
        }

        if (contentType is not null)
        {
            throw new InvalidOperationException("Encrypted token content type is unsupported.");
        }

        return Encoding.UTF8.GetString(plaintext);
    }

    private static Dictionary<string, object?> BodyToPayload<TBody>(TBody body)
        where TBody : ValkyrieJwtBody
    {
        string json = JsonSerializer.Serialize(body, body.GetType(), JsonOptions);
        return JsonSerializer.Deserialize<Dictionary<string, object?>>(json, JsonOptions) ??
            new Dictionary<string, object?>(StringComparer.Ordinal);
    }

    private static IReadOnlyDictionary<string, object?> ExtractCustomBodyClaims(Dictionary<string, object?> payload)
    {
        return payload
            .Where(item => !ReservedClaims.Contains(item.Key))
            .ToDictionary(item => item.Key, item => item.Value, StringComparer.Ordinal);
    }

    private static ValkyrieTokenProtection ResolveProtection(ValkyrieJwtBody body)
    {
        bool hasSignature = !string.IsNullOrWhiteSpace(body.Signature);
        bool hasEncryption = !string.IsNullOrWhiteSpace(body.Encryption);

        if (hasSignature && !ValkyrieAlgorithms.IsSupported(body.Signature))
        {
            throw new ArgumentException($"Signature algorithm '{body.Signature}' is not supported.", nameof(body));
        }

        if (hasEncryption && !ValkyrieEncryptionAlgorithms.IsSupported(body.Encryption))
        {
            throw new ArgumentException($"Encryption algorithm '{body.Encryption}' is not supported.", nameof(body));
        }

        return (hasSignature, hasEncryption) switch
        {
            (true, true) => ValkyrieTokenProtection.SignedAndEncrypted,
            (true, false) => ValkyrieTokenProtection.Signed,
            (false, true) => ValkyrieTokenProtection.Encrypted,
            _ => throw new ArgumentException("Body must define at least Signature or Encryption. Unprotected JWTs are not supported.", nameof(body))
        };
    }

    private async ValueTask<ValkyrieSigningKey> GetKeyForBodyAsync(
        string tenantId,
        ValkyrieJwtBody body,
        ValkyrieTokenProtection protection,
        CancellationToken cancellationToken)
    {
        ValkyrieSigningKey key = await _keyStore.GetActiveKeyAsync(tenantId, cancellationToken);
        if (protection is ValkyrieTokenProtection.Signed or ValkyrieTokenProtection.SignedAndEncrypted &&
            key.Algorithm != body.Signature)
        {
            key = await _keyStore.RotateAsync(
                tenantId,
                new ValkyrieKeyRotationRequest { Algorithm = body.Signature },
                cancellationToken);
        }

        return key;
    }

    private void PrepareBody(
        string tenantId,
        string subject,
        ValkyrieJwtBody body,
        string accessTokenId,
        DateTimeOffset issuedAt,
        DateTimeOffset expiresAt)
    {
        body.TenantId = tenantId;
        body.Subject = subject;
        body.Issuer = _options.Issuer;
        body.TokenId = accessTokenId;
        body.IssuedAt = issuedAt;
        body.NotBefore = issuedAt;
        body.ExpiresAt = expiresAt;
        body.Audiences = Normalize(body.Audiences);
        body.Roles = Normalize(body.Roles);
        body.Permissions = Normalize(body.Permissions);
        body.Signature = body.Signature?.Trim() ?? string.Empty;
        body.Encryption = body.Encryption?.Trim() ?? string.Empty;
        body.FingerprintHash = body.Fingerprint is null ? null : CryptoUtilities.Sha256Base64Url(body.Fingerprint);
    }

    private void ValidateRequest(ValkyrieTokenRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.TenantId))
        {
            throw new ArgumentException("Tenant id cannot be empty.", nameof(request));
        }

        if (string.IsNullOrWhiteSpace(request.Subject))
        {
            throw new ArgumentException("Subject cannot be empty.", nameof(request));
        }

        if (_options.RequireFingerprint && string.IsNullOrWhiteSpace(request.Fingerprint))
        {
            throw new ArgumentException("Fingerprint is required by options.", nameof(request));
        }
    }

    private void ValidateBodyRequest(string tenantId, string subject, ValkyrieJwtBody body)
    {
        if (body is null)
        {
            throw new ArgumentNullException(nameof(body));
        }

        if (string.IsNullOrWhiteSpace(tenantId))
        {
            throw new ArgumentException("Tenant id cannot be empty.", nameof(tenantId));
        }

        if (string.IsNullOrWhiteSpace(subject))
        {
            throw new ArgumentException("Subject cannot be empty.", nameof(subject));
        }

        if (_options.RequireFingerprint && string.IsNullOrWhiteSpace(body.Fingerprint))
        {
            throw new ArgumentException("Fingerprint is required by options.", nameof(body));
        }
    }

    private async Task<ValkyrieValidationResult> RejectAsync(
        string reason,
        string? tenantId,
        string? subject,
        string? tokenId,
        CancellationToken cancellationToken)
    {
        await AuditAsync(
            ValkyrieAuditEventNames.TokenRejected,
            tenantId,
            subject,
            tokenId,
            new Dictionary<string, string> { ["reason"] = reason },
            cancellationToken);

        return ValkyrieValidationResult.Fail(reason);
    }

    private ValueTask AuditAsync(
        string name,
        string? tenantId,
        string? subject,
        string? tokenId,
        IReadOnlyDictionary<string, string> data,
        CancellationToken cancellationToken)
    {
        return _auditSink.WriteAsync(
            new ValkyrieAuditEvent(name, tenantId, subject, tokenId, _clock.UtcNow, data),
            cancellationToken);
    }
}
