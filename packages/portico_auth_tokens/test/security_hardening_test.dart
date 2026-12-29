import 'dart:convert';
import 'package:clock/clock.dart';
import 'package:equatable/equatable.dart';
import 'package:jose_plus/jose.dart';
import 'package:portico_auth_tokens/portico_auth_tokens.dart';
import 'package:test/test.dart';

const _kIssuer = 'https://issuer.example.com';
const _kAudience = 'https://aud.example.com';

String _b64UrlJson(Map<String, dynamic> map) =>
    base64Url.encode(utf8.encode(jsonEncode(map))).replaceAll('=', '');

void main() {
  late JsonWebKey signingKey;
  late JsonWebKey encryptingKey;
  late AuthTokensInMemoryStorage storage;
  late DateTime now;
  late Clock clock;
  late AuthTokensManager manager;

  setUp(() {
    now = DateTime.utc(2026, 6, 1, 12, 0, 0);
    clock = Clock(() => now);
    signingKey = JsonWebKey.generate(JsonWebAlgorithm.es256.name);
    encryptingKey = JsonWebKey.generate(JsonWebAlgorithm.a256kw.name);
    storage = AuthTokensInMemoryStorage();
    manager = AuthTokensManager(
      signingKey,
      encryptingKey,
      storage,
      issuer: _kIssuer,
      audience: _kAudience,
      clock: clock,
    );
  });

  tearDown(() {
    manager.close();
  });

  group('Atomic refresh rotation CAS and missing-record error types', () {
    test(
      'concurrent newAccessToken allows only one winner and revokes lineage on replay',
      () async {
        final initial = await manager.mintTokens('alice');

        final results = await Future.wait([
          manager
              .newAccessToken(initial.refreshToken)
              .then<({bool ok, TokenSet? value, Object? error})>(
                (v) => (ok: true, value: v, error: null),
                onError: (Object e) => (ok: false, value: null, error: e),
              ),
          manager
              .newAccessToken(initial.refreshToken)
              .then<({bool ok, TokenSet? value, Object? error})>(
                (v) => (ok: true, value: v, error: null),
                onError: (Object e) => (ok: false, value: null, error: e),
              ),
        ]);

        final winners = results.where((r) => r.ok).toList();
        final losers = results.where((r) => !r.ok).toList();
        expect(winners, hasLength(1));
        expect(losers, hasLength(1));
        expect(losers.single.error, isA<RefreshTokenInvalid>());

        // Replay detection must revoke the winner's token lineage too.
        await expectLater(
          manager.validateToken(winners.single.value!.accessToken),
          throwsA(isA<AccessTokenInvalid>()),
        );
      },
    );

    test(
      'updateRefreshTokenCounter throws RefreshTokenInvalid (not raw String) on missing record',
      () async {
        await expectLater(
          () => storage.updateRefreshTokenCounter(
            serial: 'missing',
            userId: 'alice',
            lastUpdate: now,
            counter: 2,
          ),
          throwsA(isA<RefreshTokenInvalid>()),
        );
      },
    );
  });

  group(
    'Key separation, algorithm pinning, and closed JOSE header allowlist',
    () {
      test('rejects identical signingKey and encryptingKey', () {
        final sharedKey = JsonWebKey.fromJson({
          'kty': 'oct',
          'k': base64Url.encode(List<int>.filled(32, 7)).replaceAll('=', ''),
          'alg': 'HS256',
        })!;

        expect(
          () => AuthTokensManager(
            sharedKey,
            sharedKey,
            storage,
            issuer: _kIssuer,
            audience: _kAudience,
          ),
          throwsArgumentError,
        );
      });

      test(
        'rejects non-signing key as signingKey (prevents alg:none minting)',
        () {
          final encOnly = JsonWebKey.generate(JsonWebAlgorithm.a128kw.name);
          expect(
            () => AuthTokensManager(
              encOnly,
              JsonWebKey.generate(JsonWebAlgorithm.a256kw.name),
              storage,
              issuer: _kIssuer,
              audience: _kAudience,
            ),
            throwsArgumentError,
          );
        },
      );

      test('rejects weak HS256 signing key (< 256 bits)', () {
        final weakHs256 = JsonWebKey.fromJson({
          'kty': 'oct',
          'k': base64Url.encode(List<int>.filled(16, 1)).replaceAll('=', ''),
          'alg': 'HS256',
        })!;
        expect(
          () => AuthTokensManager(
            weakHs256,
            encryptingKey,
            storage,
            issuer: _kIssuer,
            audience: _kAudience,
          ),
          throwsArgumentError,
        );
      });

      test(
        'rejects disallowed JWE algorithms and explicit alg:none in constructor',
        () {
          expect(
            () => AuthTokensManager(
              signingKey,
              encryptingKey,
              storage,
              issuer: _kIssuer,
              audience: _kAudience,
              signingAlgorithm: 'none',
            ),
            throwsArgumentError,
          );

          for (final alg in [
            'A128GCMKW',
            'PBES2-HS256+A128KW',
            'RSA1_5',
            'ECDH-ES',
          ]) {
            expect(
              () => AuthTokensManager(
                signingKey,
                encryptingKey,
                storage,
                issuer: _kIssuer,
                audience: _kAudience,
                encryptingAlgorithm: alg,
              ),
              throwsArgumentError,
              reason: 'Should reject encryptingAlgorithm $alg',
            );
          }

          final disallowedKeyAlgs = ['RSA1_5', 'ECDH-ES'];
          for (final alg in disallowedKeyAlgs) {
            final badKey = JsonWebKey.generate(alg);
            expect(
              () => AuthTokensManager(
                signingKey,
                badKey,
                storage,
                issuer: _kIssuer,
                audience: _kAudience,
              ),
              throwsArgumentError,
              reason: 'Should reject JWE alg $alg',
            );
          }
        },
      );

      test(
        'rejects JWS signed with symmetric encryptingKey (cross-key confusion)',
        () async {
          final rawOct = JsonWebKey.fromJson({
            'kty': 'oct',
            'k': encryptingKey['k'],
            'alg': 'HS256',
          })!;
          final nowSec = now.millisecondsSinceEpoch ~/ 1000;
          final forgedJws =
              (JsonWebSignatureBuilder()
                    ..setProtectedHeader('typ', 'at+jwt')
                    ..jsonContent = {
                      'iat': nowSec,
                      'exp': nowSec + 3600,
                      'aud': _kAudience,
                      'iss': _kIssuer,
                      'sub': 'admin',
                      'name': 'forged',
                      'serial': 's1',
                    }
                    ..addRecipient(rawOct, algorithm: 'HS256'))
                  .build()
                  .toCompactSerialization();

          await expectLater(
            () => manager.validateToken(forgedJws),
            throwsA(isA<AccessTokenInvalid>()),
          );
        },
      );

      test('rejects EC curve / algorithm mismatch on signingKey', () {
        final p384 = JsonWebKey.generate(JsonWebAlgorithm.es384.name);
        final mismatched = JsonWebKey.fromJson({
          ...p384.toJson(),
          'alg': 'ES256',
        })!;
        expect(
          () => AuthTokensManager(
            mismatched,
            encryptingKey,
            storage,
            issuer: _kIssuer,
            audience: _kAudience,
          ),
          throwsArgumentError,
        );
      });

      test('rejects signingKey without explicit alg', () {
        final rawEc = JsonWebKey.generate(JsonWebAlgorithm.es256.name);
        final stripped = JsonWebKey.fromJson(
          Map<String, dynamic>.from(rawEc.toJson())..remove('alg'),
        )!;
        expect(
          () => AuthTokensManager(
            stripped,
            encryptingKey,
            storage,
            issuer: _kIssuer,
            audience: _kAudience,
          ),
          throwsArgumentError,
        );
      });

      test('rejects ECDH-ES epk JWE encrypted to public signingKey', () async {
        final publicSigningKey = JsonWebKey.fromJson(
          Map<String, dynamic>.from(signingKey.toJson())..remove('d'),
        )!;
        final exp = now.millisecondsSinceEpoch ~/ 1000 + 3600;
        final forgedJwe =
            (JsonWebEncryptionBuilder()
                  ..setProtectedHeader('typ', 'rt+jwe')
                  ..encryptionAlgorithm = 'A256GCM'
                  ..jsonContent = {
                    'sub': 'admin',
                    'name': 'forged',
                    'serial': 'fake-serial',
                    'counter': 1,
                    'iss': _kIssuer,
                    'aud': _kAudience,
                    'iat': now.millisecondsSinceEpoch ~/ 1000,
                    'exp': exp,
                  }
                  ..addRecipient(publicSigningKey, algorithm: 'ECDH-ES'))
                .build()
                .toCompactSerialization();

        await expectLater(
          () => manager.getPayload(forgedJwe, isRefreshToken: true),
          throwsA(isA<RefreshTokenInvalid>()),
        );
        await expectLater(
          () => manager.validateToken(forgedJwe, isRefreshToken: true),
          throwsA(isA<RefreshTokenInvalid>()),
        );
      });

      test(
        'rejects forbidden headers on 3-part JWS with AccessTokenInvalid',
        () async {
          final forbiddenHeaders = <Map<String, dynamic>>[
            {'alg': 'ES256', 'typ': 'at+jwt', 'jwk': signingKey.toJson()},
            {'alg': 'ES256', 'typ': 'at+jwt', 'jku': 'https://evil.test/jwks'},
            {'alg': 'ES256', 'typ': 'at+jwt', 'x5u': 'https://evil.test/cert'},
            {
              'alg': 'ES256',
              'typ': 'at+jwt',
              'x5c': ['AAAA'],
            },
            {'alg': 'ES256', 'typ': 'at+jwt', 'x5t': 'thumb'},
            {'alg': 'ES256', 'typ': 'at+jwt', 'x5t#S256': 'thumb256'},
            {
              'alg': 'ES256',
              'typ': 'at+jwt',
              'epk': {'kty': 'EC'},
            },
            {'alg': 'ES256', 'typ': 'at+jwt', 'cty': 'application/xml'},
            {'alg': 'ES256', 'typ': 'application/xml'},
            {'alg': 'ES256', 'typ': 'at+jwt', 'zip': 'DEF'},
            {
              'alg': 'ES256',
              'typ': 'at+jwt',
              'crit': ['exp'],
            },
            {'alg': 'ES256', 'typ': 'at+jwt', 'p2c': 1000},
            {'alg': 'ES256', 'typ': 'JWT'},
            {'alg': 'none', 'typ': 'at+jwt'},
          ];

          for (final hdr in forbiddenHeaders) {
            final token = '${_b64UrlJson(hdr)}.${_b64UrlJson({'sub': 'a'})}.AA';
            await expectLater(
              () => manager.getPayload(token),
              throwsA(isA<AccessTokenInvalid>()),
              reason: 'JWS with header $hdr should throw AccessTokenInvalid',
            );
          }
        },
      );

      test(
        'rejects forbidden headers on 5-part JWE with RefreshTokenInvalid',
        () async {
          final forbiddenHeaders = <Map<String, dynamic>>[
            {
              'alg': 'A256KW',
              'enc': 'A256GCM',
              'typ': 'rt+jwe',
              'jwk': encryptingKey.toJson(),
            },
            {
              'alg': 'A256KW',
              'enc': 'A256GCM',
              'typ': 'rt+jwe',
              'jku': 'https://evil.test/jwks',
            },
            {
              'alg': 'A256KW',
              'enc': 'A256GCM',
              'typ': 'rt+jwe',
              'x5u': 'https://evil.test/cert',
            },
            {
              'alg': 'A256KW',
              'enc': 'A256GCM',
              'typ': 'rt+jwe',
              'x5c': ['AAAA'],
            },
            {
              'alg': 'A256KW',
              'enc': 'A256GCM',
              'typ': 'rt+jwe',
              'x5t': 'thumb',
            },
            {
              'alg': 'A256KW',
              'enc': 'A256GCM',
              'typ': 'rt+jwe',
              'x5t#S256': 'thumb256',
            },
            {
              'alg': 'ECDH-ES',
              'enc': 'A256GCM',
              'typ': 'rt+jwe',
              'epk': {'kty': 'EC'},
            },
            {
              'alg': 'A256KW',
              'enc': 'A256GCM',
              'typ': 'rt+jwe',
              'cty': 'application/xml',
            },
            {'alg': 'A256KW', 'enc': 'A256GCM', 'typ': 'application/xml'},
            {'alg': 'A256KW', 'enc': 'A256GCM', 'typ': 'rt+jwe', 'zip': 'DEF'},
            {
              'alg': 'A256KW',
              'enc': 'A256GCM',
              'typ': 'rt+jwe',
              'crit': ['enc'],
            },
            {'alg': 'A256KW', 'enc': 'A256GCM', 'typ': 'rt+jwe', 'p2c': 1000},
            {'alg': 'A256KW', 'enc': 'A128CBC-HS256', 'typ': 'rt+jwe'},
          ];

          for (final hdr in forbiddenHeaders) {
            final token = '${_b64UrlJson(hdr)}.AA.AA.AA.AA';
            await expectLater(
              () => manager.getPayload(token, isRefreshToken: true),
              throwsA(isA<RefreshTokenInvalid>()),
              reason: 'JWE with header $hdr should throw RefreshTokenInvalid',
            );
          }
        },
      );
    },
  );

  group(
    'RFC 8725 typ headers, reserved claims, temp-token isolation, and refresh storage checks',
    () {
      test(
        'minted tokens stamp RFC 8725 typ headers and A256GCM enc',
        () async {
          final set = await manager.mintTokens('alice');
          final atHeader =
              jsonDecode(
                    utf8.decode(
                      base64Url.decode(
                        base64Url.normalize(set.accessToken.split('.').first),
                      ),
                    ),
                  )
                  as Map<String, dynamic>;
          final rtHeader =
              jsonDecode(
                    utf8.decode(
                      base64Url.decode(
                        base64Url.normalize(set.refreshToken.split('.').first),
                      ),
                    ),
                  )
                  as Map<String, dynamic>;

          expect(atHeader['typ'], 'at+jwt');
          expect(
            atHeader.keys.toSet().difference({'alg', 'typ', 'kid'}),
            isEmpty,
          );
          expect(rtHeader['typ'], 'rt+jwe');
          expect(rtHeader['enc'], 'A256GCM');
          expect(
            rtHeader.keys.toSet().difference({'alg', 'enc', 'typ', 'kid'}),
            isEmpty,
          );

          final temp = await manager.generateTempToken(set.accessToken);
          final tempHeader =
              jsonDecode(
                    utf8.decode(
                      base64Url.decode(
                        base64Url.normalize(temp.split('.').first),
                      ),
                    ),
                  )
                  as Map<String, dynamic>;
          expect(tempHeader['typ'], 'temp+jwt');
        },
      );

      test(
        'rejects reserved claims (including jti: null) in extraClaims',
        () async {
          final set = await manager.mintTokens('alice');
          await expectLater(
            () => manager.generateTempToken(
              set.accessToken,
              extraClaims: {'jti': null},
            ),
            throwsArgumentError,
          );
          await expectLater(
            () => manager.mintTokens('alice', extraClaims: {'sub': 'admin'}),
            throwsArgumentError,
          );
          await expectLater(
            () => manager.newAccessToken(
              set.refreshToken,
              extraClaims: {'exp': 9999999999},
            ),
            throwsArgumentError,
          );
        },
      );

      test('standard validateToken rejects temp+jwt by default', () async {
        final set = await manager.mintTokens('alice');
        final temp = await manager.generateTempToken(set.accessToken);

        await expectLater(
          () => manager.validateToken(temp),
          throwsA(isA<AccessTokenInvalid>()),
        );
      });

      test(
        'generateTempToken caps expiresIn to parent access token exp',
        () async {
          final set = await manager.mintTokens('alice');
          now = now.add(
            const Duration(minutes: 55),
          ); // 5 minutes remaining on AT
          final temp = await manager.generateTempToken(
            set.accessToken,
            expiresIn: const Duration(hours: 2),
          );
          final payload =
              jsonDecode(
                    utf8.decode(
                      base64Url.decode(base64Url.normalize(temp.split('.')[1])),
                    ),
                  )
                  as Map<String, dynamic>;
          final parentPayload =
              jsonDecode(
                    utf8.decode(
                      base64Url.decode(
                        base64Url.normalize(set.accessToken.split('.')[1]),
                      ),
                    ),
                  )
                  as Map<String, dynamic>;
          expect(payload['exp'], lessThanOrEqualTo(parentPayload['exp']));
        },
      );

      test(
        'validateToken(isRefreshToken: true) rejects revoked refresh token after restart',
        () async {
          final set = await manager.mintTokens('alice');
          await manager.invalidateAllRefreshTokens('alice');

          final restarted = AuthTokensManager(
            signingKey,
            encryptingKey,
            storage,
            issuer: _kIssuer,
            audience: _kAudience,
            clock: clock,
          );
          addTearDown(restarted.close);

          await expectLater(
            () =>
                restarted.validateToken(set.refreshToken, isRefreshToken: true),
            throwsA(isA<RefreshTokenInvalid>()),
          );
        },
      );
    },
  );

  group('JOSE exception normalization, exp boundary, and nbf enforcement', () {
    test(
      'tampered signature throws AccessTokenInvalid, not JoseException',
      () async {
        final set = await manager.mintTokens('alice');
        final parts = set.accessToken.split('.');
        final tampered =
            '${parts[0]}.${parts[1]}.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
        await expectLater(
          () => manager.getPayload(tampered),
          throwsA(isA<AccessTokenInvalid>()),
        );
      },
    );

    test('rejects token at exact exp boundary (now == exp)', () async {
      final set = await manager.mintTokens('alice');
      now = now.add(const Duration(hours: 1));
      await expectLater(
        () => manager.validateToken(set.accessToken),
        throwsA(isA<AccessTokenInvalid>()),
      );
    });

    test('rejects token with future nbf claim', () async {
      final nowSec = now.millisecondsSinceEpoch ~/ 1000;
      final builder = JsonWebSignatureBuilder()
        ..setProtectedHeader('typ', 'at+jwt')
        ..jsonContent = {
          'iat': nowSec,
          'nbf': nowSec + 600,
          'exp': nowSec + 3600,
          'aud': _kAudience,
          'iss': _kIssuer,
          'sub': 'alice',
          'name': 'tester',
          'serial': 's1',
        }
        ..addRecipient(signingKey, algorithm: signingKey.algorithm);
      final token = builder.build().toCompactSerialization();

      await expectLater(
        () => manager.validateToken(token),
        throwsA(isA<AccessTokenInvalid>()),
      );
    });
  });

  group('TokenSet UTC serialization and redacted toString', () {
    test('serializes expirationDate in UTC with Z suffix', () {
      final localTime = DateTime(2026, 6, 1, 12, 30, 0);
      final set = TokenSet(
        name: 'dev',
        refreshToken: 'secret-rt',
        accessToken: 'secret-at',
        expirationDate: localTime,
      );
      final serialized = set.toJson()['expiration_date'] as String;
      expect(serialized, endsWith('Z'));
      expect(DateTime.parse(serialized).isUtc, isTrue);
    });

    test(
      'toString redacts accessToken and refreshToken even with EquatableConfig.stringify',
      () {
        final prev = EquatableConfig.stringify;
        EquatableConfig.stringify = true;
        addTearDown(() => EquatableConfig.stringify = prev);

        final set = TokenSet(
          name: 'dev',
          refreshToken: 'super-secret-refresh-token',
          accessToken: 'super-secret-access-token',
          expirationDate: DateTime.utc(2026, 6, 1, 12, 0, 0),
        );
        final rendered = set.toString();
        expect(rendered, isNot(contains('super-secret-refresh-token')));
        expect(rendered, isNot(contains('super-secret-access-token')));
      },
    );
  });

  group(
    'Refresh CAS, dir/RSA JWE, validateTempToken, clock skew, revocation, and pruning',
    () {
      test(
        'compareAndIncrementRefreshTokenCounter handles rotated, counterMismatch, missing',
        () async {
          await storage.recordRefreshToken(
            serial: 's1',
            userId: 'alice',
            initial: now,
            lastUpdate: now,
            counter: 1,
            name: 'dev',
          );

          expect(
            await storage.compareAndIncrementRefreshTokenCounter(
              serial: 's1',
              userId: 'alice',
              expectedCounter: 1,
              newCounter: 2,
              lastUpdate: now.add(const Duration(minutes: 1)),
            ),
            RefreshRotationResult.rotated,
          );
          expect(
            await storage.compareAndIncrementRefreshTokenCounter(
              serial: 's1',
              userId: 'alice',
              expectedCounter: 1,
              newCounter: 2,
              lastUpdate: now.add(const Duration(minutes: 2)),
            ),
            RefreshRotationResult.counterMismatch,
          );
          expect(
            await storage.compareAndIncrementRefreshTokenCounter(
              serial: 'unknown',
              userId: 'alice',
              expectedCounter: 1,
              newCounter: 2,
              lastUpdate: now,
            ),
            RefreshRotationResult.missing,
          );
        },
      );

      test(
        'supports dir + A256GCM with 256-bit key and rejects 128-bit dir key',
        () async {
          final dir256 = JsonWebKey.generate(JsonWebAlgorithm.a256gcm.name);
          final dirManager = AuthTokensManager(
            signingKey,
            dir256,
            AuthTokensInMemoryStorage(),
            issuer: _kIssuer,
            audience: _kAudience,
            clock: clock,
          );
          addTearDown(dirManager.close);

          final set = await dirManager.mintTokens('alice');
          final header =
              jsonDecode(
                    utf8.decode(
                      base64Url.decode(
                        base64Url.normalize(set.refreshToken.split('.').first),
                      ),
                    ),
                  )
                  as Map<String, dynamic>;
          expect(header['alg'], 'dir');
          expect(header['enc'], 'A256GCM');
          expect(header['typ'], 'rt+jwe');

          final rotated = await dirManager.newAccessToken(set.refreshToken);
          expect(
            (await dirManager.validateToken(rotated.accessToken)).userId,
            'alice',
          );

          final dir128 = JsonWebKey.fromJson({
            'kty': 'oct',
            'k': base64Url.encode(List<int>.filled(16, 9)).replaceAll('=', ''),
            'alg': 'dir',
          })!;
          expect(
            () => AuthTokensManager(
              signingKey,
              dir128,
              AuthTokensInMemoryStorage(),
              issuer: _kIssuer,
              audience: _kAudience,
            ),
            throwsArgumentError,
          );
        },
      );

      test(
        'supports RSA-OAEP-256 (2048-bit) and rejects 1024-bit RSA key',
        () async {
          final rsaEnc = JsonWebKey.generate(
            JsonWebAlgorithm.rsa_oaep_256.name,
          );
          final rsaManager = AuthTokensManager(
            signingKey,
            rsaEnc,
            AuthTokensInMemoryStorage(),
            issuer: _kIssuer,
            audience: _kAudience,
            clock: clock,
          );
          addTearDown(rsaManager.close);

          final set = await rsaManager.mintTokens('alice');
          final rotated = await rsaManager.newAccessToken(set.refreshToken);
          expect(
            (await rsaManager.validateToken(rotated.accessToken)).userId,
            'alice',
          );

          // Construct a 1024-bit modulus RSA JWK (128 bytes with high bit set)
          final smallModulus = List<int>.filled(128, 0xAB)..[0] = 0x80;
          final weakRsa = JsonWebKey.fromJson({
            'kty': 'RSA',
            'n': base64Url.encode(smallModulus).replaceAll('=', ''),
            'e': 'AQAB',
            'd': base64Url.encode(smallModulus).replaceAll('=', ''),
            'p': base64Url
                .encode(List<int>.filled(64, 0x55))
                .replaceAll('=', ''),
            'q': base64Url
                .encode(List<int>.filled(64, 0x33))
                .replaceAll('=', ''),
            'alg': 'RS256',
          })!;
          expect(
            () => AuthTokensManager(
              weakRsa,
              encryptingKey,
              AuthTokensInMemoryStorage(),
              issuer: _kIssuer,
              audience: _kAudience,
            ),
            throwsArgumentError,
          );
        },
      );

      test(
        'rejects oversized protected header (> 4096 bytes) before jose_plus',
        () async {
          final big = 'A' * 5000;
          await expectLater(
            () => manager.getPayload('$big.AA.AA'),
            throwsA(isA<AccessTokenInvalid>()),
          );
          await expectLater(
            () => manager.getPayload('$big.AA.AA.AA.AA', isRefreshToken: true),
            throwsA(isA<RefreshTokenInvalid>()),
          );
        },
      );

      test(
        'validateTempToken accepts temp+jwt once and rejects at+jwt and replay',
        () async {
          final set = await manager.mintTokens('alice');
          final temp = await manager.generateTempToken(set.accessToken);

          // Standard access token must be rejected by validateTempToken.
          await expectLater(
            () => manager.validateTempToken(set.accessToken),
            throwsA(isA<AccessTokenInvalid>()),
          );

          // First use succeeds and consumes jti.
          final rec = await manager.validateTempToken(temp);
          expect(rec.userId, 'alice');

          // Replay fails.
          await expectLater(
            () => manager.validateTempToken(temp),
            throwsA(isA<AccessTokenInvalid>()),
          );
        },
      );

      test(
        'validateToken(isRefreshToken: true) rejects already-rotated stale RT',
        () async {
          final set1 = await manager.mintTokens('alice');
          await manager.newAccessToken(set1.refreshToken);

          await expectLater(
            () =>
                manager.validateToken(set1.refreshToken, isRefreshToken: true),
            throwsA(isA<RefreshTokenInvalid>()),
          );
        },
      );

      test(
        'supports configurable accessTokenExpiration, markSerialRevoked, awaited onSerialRevoked',
        () async {
          var callbackFinished = false;
          final customMgr = AuthTokensManager(
            signingKey,
            encryptingKey,
            storage,
            issuer: _kIssuer,
            audience: _kAudience,
            accessTokenExpiration: const Duration(minutes: 10),
            onSerialRevoked: (serial, userId) async {
              await Future<void>.delayed(const Duration(milliseconds: 20));
              callbackFinished = true;
            },
            clock: clock,
          );
          addTearDown(customMgr.close);

          final set = await customMgr.mintTokens('alice');
          expect(set.expirationDate, now.add(const Duration(minutes: 10)));

          final rec = await customMgr.validateToken(set.accessToken);
          await customMgr.invalidateRefreshToken(rec.serial, 'alice', 1);
          expect(callbackFinished, isTrue);

          // Test markSerialRevoked on a fresh token in a second instance.
          final set2 = await customMgr.mintTokens('bob');
          final rec2 = await customMgr.validateToken(set2.accessToken);
          customMgr.markSerialRevoked(rec2.serial);
          await expectLater(
            () => customMgr.validateToken(set2.accessToken),
            throwsA(isA<AccessTokenInvalid>()),
          );
        },
      );

      test(
        'clockSkewTolerance allows tokens within skew for exp and nbf',
        () async {
          final skewMgr = AuthTokensManager(
            signingKey,
            encryptingKey,
            storage,
            issuer: _kIssuer,
            audience: _kAudience,
            clockSkewTolerance: const Duration(seconds: 30),
            clock: clock,
          );
          addTearDown(skewMgr.close);

          final nowSec = now.millisecondsSinceEpoch ~/ 1000;
          final token =
              (JsonWebSignatureBuilder()
                    ..setProtectedHeader('typ', 'at+jwt')
                    ..jsonContent = {
                      'iat': nowSec,
                      'nbf': nowSec + 20, // 20s in future, within 30s skew
                      'exp': nowSec + 60,
                      'aud': _kAudience,
                      'iss': _kIssuer,
                      'sub': 'alice',
                      'name': 'dev',
                      'serial': 's-skew',
                    }
                    ..addRecipient(signingKey, algorithm: signingKey.algorithm))
                  .build()
                  .toCompactSerialization();

          // Accepted within nbf skew.
          expect((await skewMgr.validateToken(token)).userId, 'alice');

          // Accepted 20s past exp (within 30s skew).
          now = now.add(const Duration(seconds: 80));
          expect((await skewMgr.validateToken(token)).userId, 'alice');

          // Rejected 30s past exp (at exact boundary now - skew >= exp).
          now = now.add(const Duration(seconds: 10));
          await expectLater(
            () => skewMgr.validateToken(token),
            throwsA(isA<AccessTokenInvalid>()),
          );
        },
      );

      test(
        'maxOneTimeTokens bounds active temp tokens and prunes expired via clock',
        () async {
          final boundedMgr = AuthTokensManager(
            signingKey,
            encryptingKey,
            storage,
            issuer: _kIssuer,
            audience: _kAudience,
            maxOneTimeTokens: 2,
            tempTokenLifetime: const Duration(seconds: 10),
            clock: clock,
          );
          addTearDown(boundedMgr.close);

          final set = await boundedMgr.mintTokens('alice');
          await boundedMgr.generateTempToken(set.accessToken);
          await boundedMgr.generateTempToken(set.accessToken);

          await expectLater(
            () => boundedMgr.generateTempToken(set.accessToken),
            throwsStateError,
          );

          // Advance clock past tempTokenLifetime -> lazy pruning frees slots.
          now = now.add(const Duration(seconds: 11));
          expect(boundedMgr.oneTimeTokens, isEmpty);
          await expectLater(
            boundedMgr.generateTempToken(set.accessToken),
            completes,
          );
        },
      );

      test(
        'pruneExpiredRefreshTokens removes expired records and keeps active ones',
        () async {
          final oldSet = await manager.mintTokens('old_user');
          now = now.add(const Duration(days: 61));
          final freshSet = await manager.mintTokens('fresh_user');

          final removed = await manager.pruneExpiredRefreshTokens();
          expect(removed, 1);

          final oldPayload = await manager.getPayload(
            freshSet.refreshToken,
            isRefreshToken: true,
          );
          expect(oldPayload.jsonContent['sub'], 'fresh_user');
          expect(storage.memory.length, 1);
          expect(oldSet.refreshToken, isNotEmpty);
        },
      );
    },
  );

  group(
    'Backwards compatibility: keyOperations normalization, A192KW, and TokenType',
    () {
      test(
        'normalizes legacy keyOperations to key_ops on both signing and encrypting keys',
        () async {
          final legacySign = JsonWebKey.fromJson({
            ...Map<String, dynamic>.from(signingKey.toJson())
              ..remove('key_ops'),
            'keyOperations': ['sign', 'verify'],
          })!;
          final legacyEnc = JsonWebKey.fromJson({
            'kty': 'oct',
            'k': 'Va9bvh20Q_ncW-macIma8yjZ79aJSCKN',
            'alg': 'A192KW',
            'use': 'key',
            'keyOperations': ['wrapKey', 'unwrapKey'],
          })!;

          final legacyMgr = AuthTokensManager(
            legacySign,
            legacyEnc,
            AuthTokensInMemoryStorage(),
            issuer: _kIssuer,
            audience: _kAudience,
            clock: clock,
          );
          addTearDown(legacyMgr.close);

          final set = await legacyMgr.mintTokens('alice');
          final rotated = await legacyMgr.newAccessToken(set.refreshToken);
          expect(
            (await legacyMgr.validateToken(rotated.accessToken)).userId,
            'alice',
          );
        },
      );

      test(
        'enforces normalized keyOperations restrictions (rejects missing sign or unwrapKey)',
        () {
          final verifyOnlySign = JsonWebKey.fromJson({
            ...Map<String, dynamic>.from(signingKey.toJson())
              ..remove('key_ops'),
            'keyOperations': ['verify'],
          })!;
          expect(
            () => AuthTokensManager(
              verifyOnlySign,
              encryptingKey,
              storage,
              issuer: _kIssuer,
              audience: _kAudience,
            ),
            throwsArgumentError,
          );

          final wrapOnlyEnc = JsonWebKey.fromJson({
            ...Map<String, dynamic>.from(encryptingKey.toJson())
              ..remove('key_ops'),
            'keyOperations': ['wrapKey'],
          })!;
          expect(
            () => AuthTokensManager(
              signingKey,
              wrapOnlyEnc,
              storage,
              issuer: _kIssuer,
              audience: _kAudience,
            ),
            throwsArgumentError,
          );
        },
      );

      test(
        'rejects invalid or conflicting keyOperations vs key_ops and allows identical',
        () {
          final nonStringOps = JsonWebKey.fromJson({
            ...Map<String, dynamic>.from(signingKey.toJson())
              ..remove('key_ops'),
            'keyOperations': ['sign', 123],
          })!;
          expect(
            () => AuthTokensManager(
              nonStringOps,
              encryptingKey,
              storage,
              issuer: _kIssuer,
              audience: _kAudience,
            ),
            throwsArgumentError,
          );

          final conflictingSign = JsonWebKey.fromJson({
            ...signingKey.toJson(),
            'key_ops': ['sign', 'verify'],
            'keyOperations': ['sign'],
          })!;
          expect(
            () => AuthTokensManager(
              conflictingSign,
              encryptingKey,
              storage,
              issuer: _kIssuer,
              audience: _kAudience,
            ),
            throwsArgumentError,
          );

          final conflictingEnc = JsonWebKey.fromJson({
            ...encryptingKey.toJson(),
            'key_ops': ['wrapKey', 'unwrapKey'],
            'keyOperations': ['wrapKey'],
          })!;
          expect(
            () => AuthTokensManager(
              signingKey,
              conflictingEnc,
              storage,
              issuer: _kIssuer,
              audience: _kAudience,
            ),
            throwsArgumentError,
          );

          final matchingBoth = JsonWebKey.fromJson({
            ...signingKey.toJson(),
            'key_ops': ['sign', 'verify'],
            'keyOperations': ['verify', 'sign'],
          })!;
          final okMgr = AuthTokensManager(
            matchingBoth,
            encryptingKey,
            storage,
            issuer: _kIssuer,
            audience: _kAudience,
          );
          addTearDown(okMgr.close);
          expect(okMgr, isNotNull);
        },
      );

      test(
        'TokenType enum maps RFC 8725 typ strings and encryption mode accurately',
        () {
          expect(TokenType.access.typ, 'at+jwt');
          expect(TokenType.access.isEncrypted, isFalse);
          expect(TokenType.temp.typ, 'temp+jwt');
          expect(TokenType.temp.isEncrypted, isFalse);
          expect(TokenType.refresh.typ, 'rt+jwe');
          expect(TokenType.refresh.isEncrypted, isTrue);

          expect(TokenType.tryParse('at+jwt'), TokenType.access);
          expect(TokenType.tryParse('temp+jwt'), TokenType.temp);
          expect(TokenType.tryParse('rt+jwe'), TokenType.refresh);
          expect(TokenType.tryParse('JWT'), isNull);
          expect(TokenType.tryParse('application/xml'), isNull);
          expect(TokenType.tryParse(null), isNull);
        },
      );
    },
  );

  group(
    'AuthTokensInMemoryStorage record keys prevent + delimiter collisions',
    () {
      test('serial and userId containing + do not collide', () async {
        await storage.recordRefreshToken(
          serial: 'a',
          userId: 'b+c',
          initial: now,
          lastUpdate: now,
          counter: 1,
          name: 'tok1',
        );
        await storage.recordRefreshToken(
          serial: 'a+b',
          userId: 'c',
          initial: now,
          lastUpdate: now,
          counter: 7,
          name: 'tok2',
        );

        expect(storage.memory, hasLength(2));
        expect(
          await storage.getRefreshTokenCounter(serial: 'a', userId: 'b+c'),
          [1],
        );
        expect(
          await storage.getRefreshTokenCounter(serial: 'a+b', userId: 'c'),
          [7],
        );

        await storage.invalidateRefreshToken(serial: 'a+b', userId: 'c');
        expect(
          await storage.getRefreshTokenCounter(serial: 'a', userId: 'b+c'),
          [1],
        );
        expect(
          await storage.getRefreshTokenCounter(serial: 'a+b', userId: 'c'),
          isEmpty,
        );
      });
    },
  );
}
