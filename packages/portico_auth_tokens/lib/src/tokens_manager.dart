import 'dart:async';
import 'dart:collection';
import 'dart:convert';

import 'package:clock/clock.dart';
import 'package:jose_plus/jose.dart';
import 'package:logging/logging.dart';
import 'package:meta/meta.dart';
import 'package:namer/namer.dart' as namer;
import 'package:uuid/uuid.dart';

import 'token_exceptions.dart';
import 'token_record.dart';
import 'token_set.dart';
import 'token_type.dart';
import 'tokens_storage_adapter.dart';

/// A service that handles authentication using JWTs (JSON Web Tokens).
///
/// This service is responsible for:
/// * Minting access and refresh tokens.
/// * Validating tokens.
/// * Managing token lifecycles (expiration, rotation).
/// * Generating temporary tokens for specific actions.
///
/// It uses [AuthTokensStorageAdapter] to persist token metadata (like revocation lists)
/// and cryptographic operations (signing and encryption).
class AuthTokensManager {
  static final log = Logger('auth.server');

  static const _contentEncryptionAlgorithm = 'A256GCM';
  static const _maxHeaderEncodedBytes = 4096;

  static const _allowedJwsHeaderKeys = {'alg', 'typ', 'kid'};
  static const _allowedJweHeaderKeys = {'alg', 'enc', 'typ', 'kid'};

  static const _allowedSigningAlgorithms = {
    'ES256',
    'ES384',
    'ES512',
    'RS256',
    'RS384',
    'RS512',
    'PS256',
    'PS384',
    'PS512',
    'HS256',
    'HS384',
    'HS512',
    'EdDSA',
  };

  static const _allowedEncryptingAlgorithms = {
    'A128KW',
    'A192KW',
    'A256KW',
    'dir',
    'RSA-OAEP',
    'RSA-OAEP-256',
  };

  static const _reservedClaims = {
    'iss',
    'sub',
    'aud',
    'exp',
    'nbf',
    'iat',
    'jti',
    'serial',
    'name',
    'counter',
  };

  /// The key used to sign access tokens (JWS).
  final JsonWebKey signingKey;

  /// The key used to encrypt refresh tokens (JWE).
  final JsonWebKey encryptingKey;

  /// [RFC-7519 Issuer](https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.1)
  ///
  /// > The "iss" (issuer) claim identifies the principal that issued the
  /// > JWT.  The processing of this claim is generally application specific.
  /// > The "iss" value is a case-sensitive string containing a StringOrURI
  /// > value.  Use of this claim is OPTIONAL.
  final String issuer;

  /// [RFC-7519 Audience](https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.3)
  ///
  /// > The "aud" (audience) claim identifies the recipients that the JWT is
  /// > intended for.  Each principal intended to process the JWT MUST
  /// > identify itself with a value in the audience claim.  If the principal
  /// > processing the claim does not identify itself with a value in the
  /// > "aud" claim when this claim is present, then the JWT MUST be
  /// > rejected.  In the general case, the "aud" value is an array of case-
  /// > sensitive strings, each containing a StringOrURI value.  In the
  /// > special case when the JWT has one audience, the "aud" value MAY be a
  /// > single case-sensitive string containing a StringOrURI value.  The
  /// > interpretation of audience values is generally application specific.
  /// > Use of this claim is OPTIONAL.
  final String audience;

  late final JsonWebKeyStore _signingKeyStore;
  late final JsonWebKeyStore _encryptingKeyStore;
  late final JsonWebKey _effectiveSigningKey;
  late final JsonWebKey _effectiveEncryptingKey;
  late final String _signingAlgorithm;
  late final String _encryptingAlgorithm;

  /// The storage adapter for persisting token data.
  final AuthTokensStorageAdapter storage;

  /// Active single-use temporary token IDs mapped to their UTC expiry time.
  final _oneTimeTokens = <String, DateTime>{};

  /// These tokens will only live for a very short time.
  @visibleForTesting
  Set<String> get oneTimeTokens {
    _pruneExpiredOneTimeTokens();
    return UnmodifiableSetView(_oneTimeTokens.keys.toSet());
  }

  /// Maximum number of concurrently tracked single-use temporary tokens.
  final int maxOneTimeTokens;

  /// Life span of a temporary token before its removed.
  final Duration tempTokenLifetime;

  /// Default lifetime of minted access tokens.
  final Duration accessTokenExpiration;

  /// The maximum duration a refresh token is valid.
  final Duration maxRefreshTokenLifetime;

  /// Allowed clock skew when validating `exp` and `nbf` claims.
  final Duration clockSkewTolerance;

  /// Optional callback for when a serial is revoked (e.g. replay attack or logout).
  /// This allows external systems (like Redis) to be notified.
  final Future<void> Function(String serial, String userId)? onSerialRevoked;

  final Clock clock;
  static final _uuid = const Uuid();

  // --- Revocation Cache (Generational) ---
  // We keep two sets: current and previous. On each accessTokenExpiration
  // bucket (minimum 1 minute), we rotate. This ensures a revoked serial stays
  // in memory for at least accessTokenExpiration (1 hour by default) and at
  // most 2 * accessTokenExpiration (2 hours by default).
  var _revokedSerials = <String>{};
  var _prevRevokedSerials = <String>{};
  Timer? _cleanupTimer;

  // Per-serial async serialization queue to prevent overlapping rotation/logout races.
  final _serialLocks = <String, Future<void>>{};

  /// Creates a new [AuthTokensManager].
  ///
  /// Requires a [signingKey] for JWS and an [encryptingKey] for JWE.
  /// [storage] is used to persist token state.
  ///
  /// [issuer] and [audience] are required JWT claims (RFC 7519).
  ///
  /// Throws [ArgumentError] if [signingKey] and [encryptingKey] share key
  /// material, omit or disagree on supported algorithms, fail strength checks,
  /// or if any lifetime/capacity parameter is out of range.
  ///
  /// Optionally:
  ///   * Define the duration of the [tempTokenLifetime] - shorter is better.
  ///   * Override the [accessTokenExpiration] (defaults to 1 hour).
  ///   * Override the [maxRefreshTokenLifetime].
  ///   * Configure [clockSkewTolerance] for `exp`/`nbf` validation.
  ///   * Cap active one-time tokens with [maxOneTimeTokens].
  ///   * Specify [signingAlgorithm] or [encryptingAlgorithm] explicitly when
  ///     the corresponding JWK omits `alg`.
  ///   * Provide [onSerialRevoked] to handle revocation events externally.
  AuthTokensManager(
    this.signingKey,
    this.encryptingKey,
    this.storage, {
    required this.issuer,
    required this.audience,
    this.tempTokenLifetime = const Duration(seconds: 30),
    this.accessTokenExpiration = const Duration(hours: 1),
    this.maxRefreshTokenLifetime = const Duration(days: 60),
    this.clockSkewTolerance = Duration.zero,
    this.maxOneTimeTokens = 10000,
    String? signingAlgorithm,
    String? encryptingAlgorithm,
    this.onSerialRevoked,
    @visibleForTesting this.clock = const Clock(),
  }) {
    if (tempTokenLifetime <= Duration.zero) {
      throw ArgumentError.value(
        tempTokenLifetime,
        'tempTokenLifetime',
        'must be positive',
      );
    }
    if (accessTokenExpiration <= Duration.zero) {
      throw ArgumentError.value(
        accessTokenExpiration,
        'accessTokenExpiration',
        'must be positive',
      );
    }
    if (maxRefreshTokenLifetime <= Duration.zero) {
      throw ArgumentError.value(
        maxRefreshTokenLifetime,
        'maxRefreshTokenLifetime',
        'must be positive',
      );
    }
    if (clockSkewTolerance.isNegative) {
      throw ArgumentError.value(
        clockSkewTolerance,
        'clockSkewTolerance',
        'must be non-negative',
      );
    }
    if (maxOneTimeTokens <= 0) {
      throw ArgumentError.value(
        maxOneTimeTokens,
        'maxOneTimeTokens',
        'must be positive',
      );
    }

    _validateAndConfigureKeys(
      signingAlgorithm: signingAlgorithm,
      encryptingAlgorithm: encryptingAlgorithm,
    );

    final rotationPeriod = accessTokenExpiration >= const Duration(minutes: 1)
        ? accessTokenExpiration
        : const Duration(minutes: 1);
    _cleanupTimer = Timer.periodic(rotationPeriod, (_) {
      _prevRevokedSerials = _revokedSerials;
      _revokedSerials = <String>{};
      _pruneExpiredOneTimeTokens();
      unawaited(
        pruneExpiredRefreshTokens().catchError((Object e) {
          log.warning('Failed to prune expired refresh tokens: $e');
          return 0;
        }),
      );
    });
  }

  /// Dispose of the cleanup timer.
  void close() {
    _cleanupTimer?.cancel();
  }

  /// Marks [serial] as revoked in this instance's in-memory revocation cache.
  ///
  /// Intended for external revocation listeners (e.g. Redis pub/sub) to
  /// propagate revocations from peer server instances.
  void markSerialRevoked(String serial) {
    _revokedSerials.add(serial);
  }

  /// Prunes refresh token records from [storage] whose `lastUpdate` is older
  /// than `clock.now().toUtc() - maxRefreshTokenLifetime`.
  Future<int> pruneExpiredRefreshTokens() {
    final cutoff = clock.now().toUtc().subtract(maxRefreshTokenLifetime);
    return storage.pruneExpiredRefreshTokens(cutoff);
  }

  /// Generate a temporary token for [accessToken] that will expire.
  ///
  /// This should only be called from authenticated locations. The temporary
  /// token's expiration is capped to the remaining lifetime of [accessToken].
  Future<String> generateTempToken(
    String accessToken, {
    Duration? expiresIn,
    Map<String, dynamic> extraClaims = const <String, dynamic>{},
  }) async {
    _validateExtraClaims(extraClaims);
    final requestedLifetime = expiresIn ?? tempTokenLifetime;
    if (requestedLifetime <= Duration.zero) {
      throw ArgumentError.value(
        requestedLifetime,
        'expiresIn',
        'must be positive',
      );
    }

    // Standard access token only (prevents temp-token chaining).
    final tokenData = await getPayload(accessToken);
    if (tokenData.jsonContent case {
      'sub': String subject,
      'name': String name,
      'serial': String serial,
      'exp': num parentExp,
    }) {
      if (tokenData.jsonContent['jti'] != null) {
        throw const AccessTokenInvalid(
          'temp token used to generate a temp token',
        );
      }

      final now = clock.now().toUtc();
      final remainingSeconds = parentExp.toInt() - now.secondsSinceEpoch;
      if (remainingSeconds <= 0) {
        throw const AccessTokenInvalid('expired jwt');
      }

      final maxAllowed = Duration(seconds: remainingSeconds);
      final effectiveLifetime = requestedLifetime < maxAllowed
          ? requestedLifetime
          : maxAllowed;

      _pruneExpiredOneTimeTokens();
      if (_oneTimeTokens.length >= maxOneTimeTokens) {
        throw StateError('Maximum active temporary tokens exceeded');
      }

      final jwtId = _uuid.v4();
      final jwt = _buildSignedToken(
        subject,
        name: name,
        serial: serial,
        tokenType: TokenType.temp,
        expiresIn: effectiveLifetime,
        extraClaims: extraClaims,
        jti: jwtId,
      );

      _oneTimeTokens[jwtId] = now.add(effectiveLifetime);
      return jwt;
    }
    throw const AccessTokenInvalid('Expecting access token');
  }

  /// Generates an access token for the [userId].
  @visibleForTesting
  String generateAccessToken(
    String userId, {
    required String name,
    required String serial,
    Duration? expiresIn,
    Map<String, dynamic> extraClaims = const <String, dynamic>{},
  }) {
    _validateExtraClaims(extraClaims);
    final effectiveExpiresIn = expiresIn ?? accessTokenExpiration;
    if (effectiveExpiresIn <= Duration.zero) {
      throw ArgumentError.value(
        effectiveExpiresIn,
        'expiresIn',
        'must be positive',
      );
    }
    return _buildSignedToken(
      userId,
      name: name,
      serial: serial,
      tokenType: TokenType.access,
      expiresIn: effectiveExpiresIn,
      extraClaims: extraClaims,
    );
  }

  String _buildSignedToken(
    String userId, {
    required String name,
    required String serial,
    required TokenType tokenType,
    required Duration expiresIn,
    Map<String, dynamic> extraClaims = const <String, dynamic>{},
    String? jti,
  }) {
    assert(!tokenType.isEncrypted, 'Signed token type cannot be encrypted');
    final builder = JsonWebSignatureBuilder();
    builder.setProtectedHeader('typ', tokenType.typ);

    final now = clock.now().toUtc().secondsSinceEpoch;
    final baseClaims = <String, dynamic>{
      'iat': now,
      'exp': now + expiresIn.inSeconds,
      'aud': audience,
      'iss': issuer,
      'sub': userId,
      'name': name,
      'serial': serial,
      'jti': ?jti,
    };

    // order: don't let extra claims stomp on our base claims.
    final claims = <String, dynamic>{...extraClaims, ...baseClaims};
    builder.jsonContent = JsonWebTokenClaims.fromJson(claims);
    builder.addRecipient(_effectiveSigningKey, algorithm: _signingAlgorithm);
    return builder.build().toCompactSerialization();
  }

  /// Returns a basic validated payload from [token].
  ///
  /// By default (`isRefreshToken: false, allowTempToken: false`), accepts only
  /// [TokenType.access] (`at+jwt`). Set [allowTempToken] to `true` to also
  /// accept [TokenType.temp] (`temp+jwt`). Set [isRefreshToken] to `true` for
  /// [TokenType.refresh] (`rt+jwe`).
  Future<JosePayload> getPayload(
    String token, {
    bool isRefreshToken = false,
    bool allowTempToken = false,
  }) {
    final allowedTypes = isRefreshToken
        ? const {TokenType.refresh}
        : allowTempToken
        ? const {TokenType.access, TokenType.temp}
        : const {TokenType.access};
    return _getPayloadInternal(token, allowedTypes: allowedTypes);
  }

  Future<JosePayload> _getPayloadInternal(
    String token, {
    required Set<TokenType> allowedTypes,
  }) async {
    assert(allowedTypes.isNotEmpty);
    final isRefreshToken = allowedTypes.first.isEncrypted;
    assert(allowedTypes.every((t) => t.isEncrypted == isRefreshToken));

    Exception invalid(String reason) => isRefreshToken
        ? RefreshTokenInvalid(reason)
        : AccessTokenInvalid(reason);

    // 1. Pre-crypto closed protected-header gate (before handing token to jose_plus).
    final (:tokenType, header: _) = _parseAndValidateProtectedHeader(
      token,
      allowedTypes: allowedTypes,
    );

    // 2. Parse JOSE object and verify no unprotected headers or extra recipients exist.
    final JoseObject jwt;
    try {
      jwt = JoseObject.fromCompactSerialization(token);
    } catch (_) {
      throw invalid('invalid token format');
    }

    if (tokenType.isEncrypted && jwt is! JsonWebEncryption) {
      throw const RefreshTokenInvalid('invalid token format');
    }
    if (!tokenType.isEncrypted && jwt is! JsonWebSignature) {
      throw const AccessTokenInvalid('invalid token format');
    }

    if (jwt.sharedUnprotectedHeader != null ||
        jwt.recipients.length != 1 ||
        jwt.recipients.single.unprotectedHeader != null) {
      throw invalid('unprotected headers are not allowed');
    }

    // 3. Cryptographic verification / decryption using separated store & pinned alg.
    final JosePayload payload;
    final dynamic rawJson;
    try {
      final store = tokenType.isEncrypted
          ? _encryptingKeyStore
          : _signingKeyStore;
      final expectedAlg = tokenType.isEncrypted
          ? _encryptingAlgorithm
          : _signingAlgorithm;
      payload = await jwt.getPayload(store, allowedAlgorithms: [expectedAlg]);
      rawJson = payload.jsonContent;
    } catch (_) {
      throw invalid('invalid token signature or ciphertext');
    }

    if (rawJson is! Map<String, dynamic>) {
      throw invalid('invalid token payload');
    }

    // 4. Claims validation.
    if (rawJson case {
      'sub': String _,
      'name': String _,
      'exp': num expiration,
      'iss': String tokenIssuer,
      'aud': String tokenAudience,
      'serial': String serial,
    }) {
      final nowSeconds = clock.now().toUtc().secondsSinceEpoch;
      final skewSeconds = clockSkewTolerance.inSeconds;

      if (rawJson.containsKey('iat') && rawJson['iat'] is! num) {
        throw invalid('invalid iat claim');
      }

      if (rawJson.containsKey('nbf')) {
        final nbf = rawJson['nbf'];
        if (nbf is! num) {
          throw invalid('invalid nbf claim');
        }
        if (nowSeconds + skewSeconds < nbf) {
          throw invalid('token not yet valid');
        }
      }

      if (nowSeconds - skewSeconds >= expiration) {
        throw invalid('expired jwt');
      }
      if (tokenIssuer != issuer) {
        throw invalid('invalid issuer');
      }
      if (tokenAudience != audience) {
        throw invalid('invalid audience');
      }

      // Check Revocation Cache (In-Memory Check)
      if (_revokedSerials.contains(serial) ||
          _prevRevokedSerials.contains(serial)) {
        throw invalid('token serial revoked');
      }

      switch (tokenType) {
        case TokenType.refresh:
          if (rawJson['counter'] is! num) {
            throw const RefreshTokenInvalid('missing refresh token counter');
          }
          if (rawJson.containsKey('jti')) {
            throw const RefreshTokenInvalid('unexpected jti in refresh token');
          }
        case TokenType.temp:
          final jti = rawJson['jti'];
          if (jti is! String || jti.isEmpty) {
            throw const AccessTokenInvalid('missing jti in temp token');
          }
          _pruneExpiredOneTimeTokens();
          final expiry = _oneTimeTokens.remove(jti);
          if (expiry == null ||
              !clock.now().toUtc().isBefore(expiry.add(clockSkewTolerance))) {
            throw const AccessTokenInvalid('re-use of one-time jwt');
          }
        case TokenType.access:
          if (rawJson.containsKey('jti')) {
            throw const AccessTokenInvalid('unexpected jti in access token');
          }
      }

      return payload;
    }

    throw invalid('missing expected payloads');
  }

  /// Validates a [token] and returns a [TokenRecord].
  ///
  /// Set [isRefreshToken] to true if the token is expected to be a JWE refresh
  /// token (which also verifies active counter state in [storage]). By default,
  /// [TokenType.temp] tokens are rejected unless [allowTempToken] is `true`.
  Future<TokenRecord> validateToken(
    String token, {
    bool isRefreshToken = false,
    bool allowTempToken = false,
  }) async {
    final allowedTypes = isRefreshToken
        ? const {TokenType.refresh}
        : allowTempToken
        ? const {TokenType.access, TokenType.temp}
        : const {TokenType.access};
    final payload = await _getPayloadInternal(
      token,
      allowedTypes: allowedTypes,
    );
    final json = payload.jsonContent as Map<String, dynamic>;
    final userId = json['sub'] as String;
    final serial = json['serial'] as String;

    if (isRefreshToken) {
      final counter = json['counter'] as num;
      final counters = await storage.getRefreshTokenCounter(
        serial: serial,
        userId: userId,
      );
      if (counters.length != 1 || counters.first != counter) {
        throw const RefreshTokenInvalid('refresh token is revoked or invalid');
      }
    }

    return TokenRecord(
      userId: userId,
      name: json['name'] as String,
      serial: serial,
      claims: json,
    );
  }

  /// Validates and consumes a single-use temporary token ([TokenType.temp]).
  ///
  /// Rejects standard access tokens ([TokenType.access]) and refresh tokens
  /// ([TokenType.refresh]).
  Future<TokenRecord> validateTempToken(String token) async {
    final payload = await _getPayloadInternal(
      token,
      allowedTypes: const {TokenType.temp},
    );
    final json = payload.jsonContent as Map<String, dynamic>;
    return TokenRecord(
      userId: json['sub'] as String,
      name: json['name'] as String,
      serial: json['serial'] as String,
      claims: json,
    );
  }

  /// Retrieves the user identifier from a given token
  Future<String> getUserId(String token) async {
    final subject = (await getPayload(token)).jsonContent['sub'] as String;
    return subject;
  }

  /// Removes a token serial number from the database
  Future<void> invalidateRefreshToken(
    String serial,
    String userId,
    num counter,
  ) {
    return _withSerialLock(
      serial,
      () => _invalidateRefreshTokenUnlocked(serial, userId, counter),
    );
  }

  Future<void> _invalidateRefreshTokenUnlocked(
    String serial,
    String userId,
    num counter,
  ) async {
    log.severe(
      'killing refresh token serial chain: $serial, $userId, $counter',
    );
    // Add to in-memory revocation cache first so local requests fail closed
    // even if storage deletion or external notification fails.
    _revokedSerials.add(serial);
    await storage.invalidateRefreshToken(serial: serial, userId: userId);
    if (onSerialRevoked case final callback?) {
      await callback(serial, userId);
    }
  }

  /// Invalidates all refresh tokens for the given [userId].
  Future<void> invalidateAllRefreshTokens(String userId) async {
    log.severe('invalidating all refresh tokens for user: $userId');
    final serials = await storage.invalidateAllRefreshTokens(userId: userId);
    for (final serial in serials) {
      _revokedSerials.add(serial);
    }
    if (onSerialRevoked case final callback?) {
      for (final serial in serials) {
        await callback(serial, userId);
      }
    }
  }

  /// Mint a new token set.
  ///
  /// This operation is done at login time when a user exchanges a username
  /// and password.
  Future<TokenSet> mintTokens(
    String userId, {
    String name = '',
    Map<String, dynamic> extraClaims = const <String, dynamic>{},
  }) async {
    _validateExtraClaims(extraClaims);
    final now = clock.now().toUtc();
    final serial = _uuid.v4();
    final named = name.isNotEmpty
        ? name
        : namer.generic(adjectives: 1, verbs: 1);

    final jwe = _buildEncryptedRefreshToken(
      userId: userId,
      name: named,
      serial: serial,
      counter: 1,
      now: now,
    );

    await storage.recordRefreshToken(
      serial: serial,
      userId: userId,
      initial: now,
      lastUpdate: now,
      name: named,
      counter: 1,
    );

    final jwt = _buildSignedToken(
      userId,
      name: named,
      serial: serial,
      tokenType: TokenType.access,
      expiresIn: accessTokenExpiration,
      extraClaims: extraClaims,
    );
    return TokenSet(
      refreshToken: jwe.toCompactSerialization(),
      accessToken: jwt,
      expirationDate: now.add(accessTokenExpiration),
      name: named,
    );
  }

  /// Exchanges a [refreshToken] for a new refresh and access token.
  ///
  /// The refresh token (RT) is a JSON web encryption token (JWE). Its job is
  /// to exist for generating a new access token (signed JWT). Each JWE has a
  /// serial number, counter, sub, and expiration. The counter serves to
  /// detect replay attacks (stolen tokens) and lets the system invalidate
  /// the token serial if detected; the attacker and user will lose access.
  ///
  /// While a RT can live for days; the AT lives for a short period of time.
  /// This means while the user is active, the RT will only live for as long
  /// as the AT. While the user is inactive, the AT will expire and the RT
  /// will be needed before any authorized calls can be made.
  Future<TokenSet> newAccessToken(
    String refreshToken, {
    Map<String, dynamic> extraClaims = const <String, dynamic>{},
  }) async {
    _validateExtraClaims(extraClaims);
    final payload = await getPayload(refreshToken, isRefreshToken: true);
    final content = payload.jsonContent as Map<String, dynamic>;

    if (content case {
      'serial': String serial,
      'counter': num counter,
      'sub': String userId,
      'name': String name,
    }) {
      return _withSerialLock(serial, () async {
        // Re-check in-memory revocation after acquiring the per-serial lock.
        if (_revokedSerials.contains(serial) ||
            _prevRevokedSerials.contains(serial)) {
          throw const RefreshTokenInvalid('token serial revoked');
        }

        final now = clock.now().toUtc();
        final newCounter = counter + 1;

        final rotation = await storage.compareAndIncrementRefreshTokenCounter(
          serial: serial,
          userId: userId,
          expectedCounter: counter,
          newCounter: newCounter,
          lastUpdate: now,
        );

        switch (rotation) {
          case RefreshRotationResult.rotated:
            break;
          case RefreshRotationResult.missing:
            _revokedSerials.add(serial);
            throw RefreshTokenInvalid(
              'refresh token serial invalid (replay attack?): $serial / $userId',
            );
          case RefreshRotationResult.counterMismatch:
            await _invalidateRefreshTokenUnlocked(serial, userId, counter);
            throw RefreshTokenInvalid(
              'potential replay attack: $serial / $userId',
            );
        }

        // Guard against concurrent invalidateAllRefreshTokens(userId).
        if (_revokedSerials.contains(serial) ||
            _prevRevokedSerials.contains(serial)) {
          throw const RefreshTokenInvalid('token serial revoked');
        }

        final jwe = _buildEncryptedRefreshToken(
          userId: userId,
          name: name,
          serial: serial,
          counter: newCounter,
          now: now,
        );

        return TokenSet(
          refreshToken: jwe.toCompactSerialization(),
          accessToken: _buildSignedToken(
            userId,
            name: name,
            serial: serial,
            tokenType: TokenType.access,
            expiresIn: accessTokenExpiration,
            extraClaims: extraClaims,
          ),
          expirationDate: now.add(accessTokenExpiration),
          name: name,
        );
      });
    }

    throw const RefreshTokenInvalid('failure');
  }

  JsonWebEncryption _buildEncryptedRefreshToken({
    required String userId,
    required String name,
    required String serial,
    required num counter,
    required DateTime now,
  }) {
    final builder = JsonWebEncryptionBuilder()
      ..encryptionAlgorithm = _contentEncryptionAlgorithm
      ..setProtectedHeader('typ', TokenType.refresh.typ)
      ..jsonContent = JsonWebTokenClaims.fromJson({
        'iat': now.secondsSinceEpoch,
        'exp': now.secondsSinceEpoch + maxRefreshTokenLifetime.inSeconds,
        'aud': audience,
        'iss': issuer,
        'sub': userId,
        'counter': counter,
        'serial': serial,
        'name': name,
      })
      ..addRecipient(_effectiveEncryptingKey, algorithm: _encryptingAlgorithm);
    return builder.build();
  }

  Future<T> _withSerialLock<T>(
    String serial,
    Future<T> Function() action,
  ) async {
    final previous = _serialLocks[serial];
    final completer = Completer<void>();
    _serialLocks[serial] = completer.future;

    if (previous != null) {
      await previous.catchError((_) {});
    }

    try {
      return await action();
    } finally {
      if (identical(_serialLocks[serial], completer.future)) {
        _serialLocks.remove(serial);
      }
      completer.complete();
    }
  }

  void _pruneExpiredOneTimeTokens() {
    final now = clock.now().toUtc();
    _oneTimeTokens.removeWhere((_, expiry) => !now.isBefore(expiry));
  }

  static void _validateExtraClaims(Map<String, dynamic> extraClaims) {
    for (final key in extraClaims.keys) {
      if (_reservedClaims.contains(key)) {
        throw ArgumentError.value(
          key,
          'extraClaims',
          'Reserved claim "$key" cannot be set in extraClaims',
        );
      }
    }
  }

  ({TokenType tokenType, Map<String, dynamic> header})
  _parseAndValidateProtectedHeader(
    String token, {
    required Set<TokenType> allowedTypes,
  }) {
    final isRefreshToken = allowedTypes.first.isEncrypted;
    Exception invalid(String reason) => isRefreshToken
        ? RefreshTokenInvalid(reason)
        : AccessTokenInvalid(reason);

    final parts = token.split('.');
    final expectedParts = isRefreshToken ? 5 : 3;
    if (parts.length != expectedParts) {
      throw invalid('invalid token format');
    }

    final encodedHeader = parts[0];
    if (encodedHeader.isEmpty ||
        encodedHeader.length > _maxHeaderEncodedBytes) {
      throw invalid('invalid token header size');
    }

    final dynamic decoded;
    try {
      final bytes = base64Url.decode(base64Url.normalize(encodedHeader));
      decoded = jsonDecode(utf8.decode(bytes));
    } catch (_) {
      throw invalid('invalid token header');
    }

    if (decoded is! Map<String, dynamic> || decoded.isEmpty) {
      throw invalid('invalid token header');
    }

    // Explicit rejections for self-signed / remote / X.509 / nested / compression headers.
    if (decoded.containsKey('jwk')) {
      throw invalid('Self-signed JWTs with JWK in header are not allowed.');
    }
    if (decoded.containsKey('jku')) {
      throw invalid('JWK Set URL not allowed');
    }
    if (decoded.containsKey('x5u')) {
      throw invalid('x5u not allowed');
    }
    if (decoded.containsKey('x5c')) {
      throw invalid('x5c not allowed');
    }
    if (decoded.containsKey('x5t')) {
      throw invalid('x5t not allowed');
    }
    if (decoded.containsKey('x5t#S256')) {
      throw invalid('x5t#S256 not allowed');
    }
    if (decoded.containsKey('epk')) {
      throw invalid('epk not allowed');
    }
    if (decoded.containsKey('cty')) {
      throw invalid('cty not allowed');
    }
    if (decoded.containsKey('zip')) {
      throw invalid('zip not allowed');
    }
    if (decoded.containsKey('crit')) {
      throw invalid('crit not allowed');
    }

    // Closed protected-header allowlist.
    final allowedKeys = isRefreshToken
        ? _allowedJweHeaderKeys
        : _allowedJwsHeaderKeys;
    for (final key in decoded.keys) {
      if (!allowedKeys.contains(key)) {
        throw invalid('header parameter "$key" not allowed');
      }
    }

    // Validate alg against pinned algorithm.
    final alg = decoded['alg'];
    final expectedAlg = isRefreshToken
        ? _encryptingAlgorithm
        : _signingAlgorithm;
    if (alg is! String || alg == 'none' || alg != expectedAlg) {
      throw invalid('invalid token algorithm');
    }

    // Validate JWE content encryption algorithm.
    if (isRefreshToken) {
      final enc = decoded['enc'];
      if (enc is! String || enc != _contentEncryptionAlgorithm) {
        throw invalid('invalid token encryption algorithm');
      }
    }

    // Validate kid if present.
    if (decoded.containsKey('kid')) {
      final kid = decoded['kid'];
      if (kid is! String || kid.isEmpty) {
        throw invalid('invalid kid header');
      }
      final configuredKid = isRefreshToken
          ? _effectiveEncryptingKey.keyId
          : _effectiveSigningKey.keyId;
      if (configuredKid != null && kid != configuredKid) {
        throw invalid('unknown key id');
      }
    }

    // Validate RFC 8725 typ header (rejecting XML or unexpected token types).
    final rawTyp = decoded['typ'];
    if (rawTyp is! String || rawTyp.toLowerCase().contains('xml')) {
      throw invalid('invalid token type');
    }
    final tokenType = TokenType.tryParse(rawTyp);
    if (tokenType == null || !allowedTypes.contains(tokenType)) {
      throw invalid('invalid token type');
    }

    return (tokenType: tokenType, header: decoded);
  }

  /// Normalizes legacy `keyOperations` JWK fields into RFC 7517 `key_ops`.
  static JsonWebKey _normalizeJwk(JsonWebKey key) {
    final json = key.toJson();
    if (!json.containsKey('keyOperations')) {
      return key;
    }

    final rawLegacyOps = json['keyOperations'];
    if (rawLegacyOps is! List || !rawLegacyOps.every((e) => e is String)) {
      throw ArgumentError.value(
        rawLegacyOps,
        'keyOperations',
        'keyOperations must be a List of strings',
      );
    }
    final legacyOps = [for (final op in rawLegacyOps) op as String];

    if (json.containsKey('key_ops')) {
      final rawKeyOps = json['key_ops'];
      if (rawKeyOps is! List || !rawKeyOps.every((e) => e is String)) {
        throw ArgumentError.value(
          rawKeyOps,
          'key_ops',
          'key_ops must be a List of strings',
        );
      }
      final existingOps = [for (final op in rawKeyOps) op as String];
      final existingSet = existingOps.toSet();
      final legacySet = legacyOps.toSet();
      if (existingOps.length != legacyOps.length ||
          existingSet.length != legacySet.length ||
          !existingSet.containsAll(legacySet)) {
        throw ArgumentError(
          'Conflicting key_ops ($existingOps) and keyOperations ($legacyOps)',
        );
      }
    }

    final normalizedJson = Map<String, dynamic>.from(json)
      ..remove('keyOperations')
      ..['key_ops'] = legacyOps;
    final normalized = JsonWebKey.fromJson(normalizedJson);
    if (normalized == null) {
      throw ArgumentError('Failed to normalize JWK keyOperations to key_ops');
    }
    return normalized;
  }

  void _validateAndConfigureKeys({
    String? signingAlgorithm,
    String? encryptingAlgorithm,
  }) {
    final normalizedSigningKey = _normalizeJwk(signingKey);
    final normalizedEncryptingKey = _normalizeJwk(encryptingKey);

    if (_hasSameKeyMaterial(normalizedSigningKey, normalizedEncryptingKey)) {
      throw ArgumentError(
        'signingKey and encryptingKey must be distinct cryptographic keys',
      );
    }

    // --- Validate signingKey ---
    final resolvedSignAlg = signingAlgorithm ?? normalizedSigningKey.algorithm;
    if (resolvedSignAlg == null ||
        resolvedSignAlg == 'none' ||
        !_allowedSigningAlgorithms.contains(resolvedSignAlg)) {
      throw ArgumentError.value(
        resolvedSignAlg,
        'signingKey.algorithm',
        'Signing key must specify a supported JWS algorithm: '
            '${_allowedSigningAlgorithms.join(', ')}',
      );
    }
    if (signingAlgorithm != null &&
        normalizedSigningKey.algorithm != null &&
        normalizedSigningKey.algorithm != signingAlgorithm) {
      throw ArgumentError(
        'signingAlgorithm ($signingAlgorithm) does not match '
        'signingKey.algorithm (${normalizedSigningKey.algorithm})',
      );
    }
    if (normalizedSigningKey.publicKeyUse != null &&
        normalizedSigningKey.publicKeyUse != 'sig') {
      throw ArgumentError.value(
        normalizedSigningKey.publicKeyUse,
        'signingKey.use',
        'Signing key use must be "sig" or omitted',
      );
    }
    if (!normalizedSigningKey.usableForAlgorithm(resolvedSignAlg) ||
        !normalizedSigningKey.usableForOperation('sign') ||
        !normalizedSigningKey.usableForOperation('verify')) {
      throw ArgumentError(
        'signingKey cannot sign and verify with algorithm $resolvedSignAlg',
      );
    }
    _validateSigningKeyStrength(normalizedSigningKey, resolvedSignAlg);

    // --- Validate encryptingKey ---
    final String resolvedEncAlg;
    if (encryptingAlgorithm != null) {
      if (!_allowedEncryptingAlgorithms.contains(encryptingAlgorithm)) {
        throw ArgumentError.value(
          encryptingAlgorithm,
          'encryptingAlgorithm',
          'Unsupported JWE algorithm. Allowed: '
              '${_allowedEncryptingAlgorithms.join(', ')}',
        );
      }
      final keyAlg = normalizedEncryptingKey.algorithm;
      if (keyAlg != null) {
        final compatible = encryptingAlgorithm == 'dir'
            ? (keyAlg == 'dir' || keyAlg == _contentEncryptionAlgorithm)
            : keyAlg == encryptingAlgorithm;
        if (!compatible) {
          throw ArgumentError(
            'encryptingAlgorithm ($encryptingAlgorithm) does not match '
            'encryptingKey.algorithm ($keyAlg)',
          );
        }
      }
      resolvedEncAlg = encryptingAlgorithm;
    } else {
      final keyAlg = normalizedEncryptingKey.algorithm;
      if (keyAlg == _contentEncryptionAlgorithm) {
        resolvedEncAlg = 'dir';
      } else if (keyAlg != null &&
          _allowedEncryptingAlgorithms.contains(keyAlg)) {
        resolvedEncAlg = keyAlg;
      } else {
        throw ArgumentError.value(
          keyAlg,
          'encryptingKey.algorithm',
          'Encrypting key must specify a supported JWE algorithm: '
              '${_allowedEncryptingAlgorithms.join(', ')}',
        );
      }
    }

    if (normalizedEncryptingKey.publicKeyUse == 'sig') {
      throw ArgumentError.value(
        normalizedEncryptingKey.publicKeyUse,
        'encryptingKey.use',
        'Encrypting key cannot have use="sig"',
      );
    }

    final effectiveEncKey = _validateEncryptingKeyStrength(
      normalizedEncryptingKey,
      resolvedEncAlg,
    );

    _signingAlgorithm = resolvedSignAlg;
    _encryptingAlgorithm = resolvedEncAlg;
    _effectiveSigningKey = normalizedSigningKey;
    _effectiveEncryptingKey = effectiveEncKey;

    _signingKeyStore = JsonWebKeyStore()..addKey(_effectiveSigningKey);
    _encryptingKeyStore = JsonWebKeyStore()..addKey(_effectiveEncryptingKey);
  }

  static void _validateSigningKeyStrength(JsonWebKey key, String alg) {
    switch (alg) {
      case 'ES256':
        if (key.keyType != 'EC' || key['crv'] != 'P-256') {
          throw ArgumentError('ES256 requires an EC key on curve P-256');
        }
      case 'ES384':
        if (key.keyType != 'EC' || key['crv'] != 'P-384') {
          throw ArgumentError('ES384 requires an EC key on curve P-384');
        }
      case 'ES512':
        if (key.keyType != 'EC' || key['crv'] != 'P-521') {
          throw ArgumentError('ES512 requires an EC key on curve P-521');
        }
      case 'EdDSA':
        if (key.keyType != 'OKP' || key['crv'] != 'Ed25519') {
          throw ArgumentError('EdDSA requires an OKP Ed25519 key');
        }
      case 'HS256':
        _requireOctKeyBits(key, minBits: 256, alg: alg);
      case 'HS384':
        _requireOctKeyBits(key, minBits: 384, alg: alg);
      case 'HS512':
        _requireOctKeyBits(key, minBits: 512, alg: alg);
      case 'RS256' || 'RS384' || 'RS512' || 'PS256' || 'PS384' || 'PS512':
        _requireRsaMinBits(key, minBits: 2048, alg: alg);
    }
  }

  static JsonWebKey _validateEncryptingKeyStrength(JsonWebKey key, String alg) {
    switch (alg) {
      case 'dir':
        _requireOctKeyBits(
          key,
          exactBits: 256,
          alg: 'dir/$_contentEncryptionAlgorithm',
        );
        final ops = key.keyOperations;
        if (ops != null &&
            (!ops.contains('encrypt') || !ops.contains('decrypt'))) {
          throw ArgumentError('dir key_ops must allow encrypt and decrypt');
        }
        // Normalize alg to A256GCM for jose_plus direct encryption/decryption.
        final normalized = JsonWebKey.fromJson({
          ...key.toJson(),
          'alg': _contentEncryptionAlgorithm,
          'use': 'enc',
          'key_ops': ['encrypt', 'decrypt'],
        });
        if (normalized == null ||
            !normalized.usableForOperation('encrypt') ||
            !normalized.usableForOperation('decrypt')) {
          throw ArgumentError('encryptingKey cannot perform direct A256GCM');
        }
        return normalized;
      case 'A128KW':
        _requireOctKeyBits(key, exactBits: 128, alg: alg);
        if (!key.usableForAlgorithm(alg) ||
            !key.usableForOperation('wrapKey') ||
            !key.usableForOperation('unwrapKey')) {
          throw ArgumentError('encryptingKey cannot wrap/unwrap with A128KW');
        }
        return key;
      case 'A192KW':
        _requireOctKeyBits(key, exactBits: 192, alg: alg);
        if (!key.usableForAlgorithm(alg) ||
            !key.usableForOperation('wrapKey') ||
            !key.usableForOperation('unwrapKey')) {
          throw ArgumentError('encryptingKey cannot wrap/unwrap with A192KW');
        }
        return key;
      case 'A256KW':
        _requireOctKeyBits(key, exactBits: 256, alg: alg);
        if (!key.usableForAlgorithm(alg) ||
            !key.usableForOperation('wrapKey') ||
            !key.usableForOperation('unwrapKey')) {
          throw ArgumentError('encryptingKey cannot wrap/unwrap with A256KW');
        }
        return key;
      case 'RSA-OAEP' || 'RSA-OAEP-256':
        _requireRsaMinBits(key, minBits: 2048, alg: alg);
        if (!key.usableForAlgorithm(alg) ||
            !key.usableForOperation('wrapKey') ||
            !key.usableForOperation('unwrapKey')) {
          throw ArgumentError('encryptingKey cannot wrap/unwrap with $alg');
        }
        return key;
      default:
        throw ArgumentError('Unsupported JWE algorithm: $alg');
    }
  }

  static void _requireOctKeyBits(
    JsonWebKey key, {
    int? minBits,
    int? exactBits,
    required String alg,
  }) {
    if (key.keyType != 'oct') {
      throw ArgumentError('$alg requires an oct symmetric key');
    }
    final rawK = key['k'];
    if (rawK is! String || rawK.isEmpty) {
      throw ArgumentError('$alg key is missing "k" material');
    }
    final bytes = base64Url.decode(base64Url.normalize(rawK));
    final bits = bytes.length * 8;
    if (exactBits != null && bits != exactBits) {
      throw ArgumentError(
        '$alg requires a $exactBits-bit key (got $bits bits)',
      );
    }
    if (minBits != null && bits < minBits) {
      throw ArgumentError(
        '$alg requires at least a $minBits-bit key (got $bits bits)',
      );
    }
  }

  static void _requireRsaMinBits(
    JsonWebKey key, {
    required int minBits,
    required String alg,
  }) {
    if (key.keyType != 'RSA') {
      throw ArgumentError('$alg requires an RSA key');
    }
    final rawN = key['n'];
    if (rawN is! String || rawN.isEmpty) {
      throw ArgumentError('$alg RSA key is missing modulus "n"');
    }
    final bytes = base64Url.decode(base64Url.normalize(rawN));
    final trimmed = bytes.skipWhile((b) => b == 0).toList();
    final bits = trimmed.isEmpty
        ? 0
        : (trimmed.length - 1) * 8 + trimmed.first.bitLength;
    if (bits < minBits) {
      throw ArgumentError(
        '$alg requires an RSA key of at least $minBits bits (got $bits bits)',
      );
    }
  }

  static bool _hasSameKeyMaterial(JsonWebKey a, JsonWebKey b) {
    if (identical(a, b) || a == b) return true;
    if (a.keyType != b.keyType) return false;
    return switch (a.keyType) {
      'oct' => a['k'] != null && a['k'] == b['k'],
      'RSA' => a['n'] != null && a['n'] == b['n'] && a['e'] == b['e'],
      'EC' =>
        a['crv'] == b['crv'] &&
            a['x'] != null &&
            a['x'] == b['x'] &&
            a['y'] == b['y'],
      'OKP' => a['crv'] == b['crv'] && a['x'] != null && a['x'] == b['x'],
      _ => false,
    };
  }
}

extension SecondsSinceEpoch on DateTime {
  int get secondsSinceEpoch => millisecondsSinceEpoch ~/ 1000;
}
