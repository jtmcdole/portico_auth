import 'dart:convert';
import 'dart:io';

import 'package:dart_frog/dart_frog.dart';
import 'package:jose_plus/jose.dart';
import 'package:logging/logging.dart';
import 'package:mocktail/mocktail.dart';
import 'package:portico_auth_credentials/portico_auth_credentials.dart';
import 'package:portico_auth_roles/portico_auth_roles.dart';
import 'package:portico_auth_server_frog/portico_auth_server_frog.dart';
import 'package:portico_auth_tokens/portico_auth_tokens.dart';
import 'package:test/test.dart';

const _kIssuer = 'https://issuer.example.com';
const _kAudience = 'https://aud.example.com';

class _FastTestHasher implements HashAdapter {
  @override
  Future<List<int>> salt() async => List<int>.generate(16, (i) => i + 1);

  @override
  Future<List<int>> hash(String password, List<int> salt) async => [
    ...utf8.encode(password),
    ...salt,
  ];
}

class _TestRequestContext implements RequestContext {
  @override
  final Request request;

  final Map<Type, Object> _providers;

  _TestRequestContext(this.request, [Map<Type, Object>? providers])
    : _providers = providers ?? {};

  @override
  T read<T>() {
    final value = _providers[T];
    if (value == null) {
      throw StateError('No provider for $T');
    }
    return value as T;
  }

  @override
  RequestContext provide<T extends Object?>(T Function() create) {
    final next = Map<Type, Object>.from(_providers);
    final created = create();
    if (created != null) {
      next[T] = created;
    }
    return _TestRequestContext(request, next);
  }

  @override
  Map<String, String> get mountedParams => const {};
}

class _MockTokens extends Mock implements AuthTokensManager {}

class _MockCredentials extends Mock implements AuthCredentialsManager {}

class _MockRoles extends Mock implements AuthRoleManager {}

void main() {
  late JsonWebKey signingKey;
  late JsonWebKey encryptingKey;
  late AuthTokensInMemoryStorage tokenStorage;
  late AuthTokensManager tokens;
  late AuthCredentialsInMemoryStorage credStorage;
  late AuthCredentialsManager credentials;
  late AuthRolesInMemoryStorage roleStorage;
  late AuthRoleManager roles;
  late AuthFrog frogAuth;

  setUp(() async {
    signingKey = JsonWebKey.generate(JsonWebAlgorithm.es256.name);
    encryptingKey = JsonWebKey.generate(JsonWebAlgorithm.a256kw.name);
    tokenStorage = AuthTokensInMemoryStorage();
    tokens = AuthTokensManager(
      signingKey,
      encryptingKey,
      tokenStorage,
      issuer: _kIssuer,
      audience: _kAudience,
    );
    credStorage = AuthCredentialsInMemoryStorage();
    credentials = AuthCredentialsManager(
      storage: credStorage,
      hasher: _FastTestHasher(),
    );
    roleStorage = AuthRolesInMemoryStorage();
    roles = AuthRoleManager(roleStorage);
    await roles.createRole(
      name: 'admin',
      displayName: 'Admin',
      description: 'Administrator',
    );
    frogAuth = AuthFrog(
      tokens: tokens,
      credentials: credentials,
      roles: roles,
      maxAuthContentLength: 1024,
    );
  });

  tearDown(() {
    tokens.close();
  });

  group('Coordinated fail-closed user deletion', () {
    test(
      'deleteUser prevents re-registered account from inheriting admin roles or reusing old refresh tokens',
      () async {
        await credentials.registerUser('alice@example.com', 'OldPassword123!');
        await roles.assignRoleToUser(
          userId: 'alice@example.com',
          roleName: 'admin',
        );
        final initial = await tokens.mintTokens('alice@example.com');

        await frogAuth.deleteUser('alice@example.com');

        final regRes = await frogAuth.register(
          _TestRequestContext(
            Request.post(
              Uri.parse('https://example.com/register'),
              headers: {'content-type': 'application/json'},
              body: jsonEncode({
                'user_id': 'alice@example.com',
                'password': 'NewPassword456!',
              }),
            ),
          ),
        );
        expect(regRes.statusCode, HttpStatus.ok);

        final loginRes = await frogAuth.login(
          _TestRequestContext(
            Request.post(
              Uri.parse('https://example.com/login'),
              headers: {'content-type': 'application/json'},
              body: jsonEncode({
                'user_id': 'alice@example.com',
                'password': 'NewPassword456!',
              }),
            ),
          ),
        );
        expect(loginRes.statusCode, HttpStatus.ok);
        final loginTokens = TokenSet.fromJson(
          await loginRes.json() as Map<String, dynamic>,
        );
        final verified = await tokens.validateToken(loginTokens.accessToken);
        expect(verified.claims['roles'], isEmpty);

        final refreshRes = await frogAuth.refresh(
          _TestRequestContext(
            Request.post(
              Uri.parse('https://example.com/refresh'),
              headers: {'content-type': 'application/json'},
              body: jsonEncode({'refresh_token': initial.refreshToken}),
            ),
          ),
        );
        expect(refreshRes.statusCode, HttpStatus.unauthorized);
      },
    );
  });

  group('Scoped RBAC parity on UserRole, User, and AuthFrog.requiredRole', () {
    test('UserRole preserves null global scope vs non-empty scope', () {
      const globalRole = UserRole(role: 'admin');
      const scopedRole = UserRole(role: 'admin', scope: 'org:1');
      expect(globalRole.scope, isNull);
      expect(UserRole.fromJson(globalRole.toJson()), globalRole);
      expect(UserRole.fromJson({'role': 'admin', 'scope': null}).scope, isNull);
      expect(UserRole.fromJson(scopedRole.toJson()), scopedRole);
      expect(
        globalRole,
        isNot(equals(const UserRole(role: 'admin', scope: ''))),
      );
    });

    test(
      'User.hasRole and AuthFrog.requiredRole enforce exact scope matching',
      () async {
        const user = User(
          id: 'alice',
          roles: [
            UserRole(role: 'admin', scope: 'org:1'),
            UserRole(role: 'viewer'),
          ],
        );

        expect(user.hasRole('viewer'), isTrue);
        expect(user.hasRole('viewer', scope: ''), isFalse);
        expect(user.hasRole('admin'), isFalse);
        expect(user.hasRole('admin', scope: 'org:1'), isTrue);
        expect(user.hasRole('admin', scope: 'org:2'), isFalse);

        final protected = frogAuth.requiredRole('admin', scope: 'org:1')(
          (_) => Response(body: 'allowed'),
        );

        // Missing User in context -> 401.
        final unauthRes = await protected(
          _TestRequestContext(
            Request.get(Uri.parse('https://example.com/org')),
          ),
        );
        expect(unauthRes.statusCode, HttpStatus.unauthorized);
        expect(unauthRes.headers['www-authenticate'], 'Bearer');

        // Matching scoped user -> 200.
        final okRes = await protected(
          _TestRequestContext(
            Request.get(Uri.parse('https://example.com/org')),
            {User: user},
          ),
        );
        expect(okRes.statusCode, HttpStatus.ok);

        // Wrong scope -> 403 JSON with nosniff.
        final wrongScope = frogAuth.requiredRole('admin', scope: 'org:2')(
          (_) => Response(body: 'allowed'),
        );
        final deniedRes = await wrongScope(
          _TestRequestContext(
            Request.get(Uri.parse('https://example.com/org')),
            {User: user},
          ),
        );
        expect(deniedRes.statusCode, HttpStatus.forbidden);
        expect(deniedRes.headers['x-content-type-options'], 'nosniff');
        expect(
          deniedRes.headers['content-type'],
          'application/json; charset=utf-8',
        );
      },
    );
  });

  group('Bounded body streaming, strict media type, and POST enforcement', () {
    test(
      'rejects streamed body exceeding maxAuthContentLength despite small Content-Length header with 413',
      () async {
        final oversized = utf8.encode(
          jsonEncode({'user_id': 'alice@example.com', 'password': 'A' * 2048}),
        );
        final req = Request(
          'POST',
          Uri.parse('https://example.com/register'),
          headers: {'content-type': 'application/json', 'content-length': '10'},
          body: Stream<List<int>>.fromIterable([
            oversized.sublist(0, 64),
            oversized.sublist(64),
          ]),
        );

        final res = await frogAuth.register(_TestRequestContext(req));
        expect(res.statusCode, HttpStatus.requestEntityTooLarge);
      },
    );

    test(
      'rejects XML and plain text Content-Type with 415 and accepts Application/JSON with charset',
      () async {
        for (final ct in [
          'application/xml',
          'text/xml',
          'application/xhtml+xml',
          'text/plain',
        ]) {
          final res = await frogAuth.login(
            _TestRequestContext(
              Request.post(
                Uri.parse('https://example.com/login'),
                headers: {'content-type': ct},
                body: '{"user_id":"alice","password":"Password123!"}',
              ),
            ),
          );
          expect(res.statusCode, HttpStatus.unsupportedMediaType);
        }

        // Valid chunked JSON with mixed-case Content-Type + charset succeeds.
        final payload = utf8.encode(
          jsonEncode({
            'user_id': 'chunked@example.com',
            'password': 'Password123!',
          }),
        );
        final okRes = await frogAuth.register(
          _TestRequestContext(
            Request(
              'POST',
              Uri.parse('https://example.com/register'),
              headers: {'content-type': 'Application/JSON; charset=utf-8'},
              body: Stream<List<int>>.value(payload),
            ),
          ),
        );
        expect(okRes.statusCode, HttpStatus.ok);
      },
    );

    test('rejects non-POST methods with 405 and Allow: POST', () async {
      final handlers = [
        frogAuth.register,
        frogAuth.login,
        frogAuth.refresh,
        frogAuth.logout,
        frogAuth.updatePassword,
        frogAuth.generateTempToken,
      ];

      for (final h in handlers) {
        final res = await h(
          _TestRequestContext(
            Request.get(Uri.parse('https://example.com/endpoint')),
          ),
        );
        expect(res.statusCode, HttpStatus.methodNotAllowed);
        expect(res.headers['allow'], 'POST');
      }
    });
  });

  group('AuthFrog logout parity, enumeration/overload mapping, and log hygiene', () {
    test(
      'logout revokes JSON refresh_token without Authorization header (matching AuthClient)',
      () async {
        await credentials.registerUser('alice@example.com', 'Password123!');
        final set = await tokens.mintTokens('alice@example.com');

        final logoutRes = await frogAuth.logout(
          _TestRequestContext(
            Request.post(
              Uri.parse('https://example.com/logout'),
              headers: {'content-type': 'application/json'},
              body: jsonEncode({'refresh_token': set.refreshToken}),
            ),
          ),
        );
        expect(logoutRes.statusCode, HttpStatus.noContent);
        expect(logoutRes.headers['cache-control'], 'no-store');
        expect(tokenStorage.memory, isEmpty);

        final refreshAfter = await frogAuth.refresh(
          _TestRequestContext(
            Request.post(
              Uri.parse('https://example.com/refresh'),
              headers: {'content-type': 'application/json'},
              body: jsonEncode({'refresh_token': set.refreshToken}),
            ),
          ),
        );
        expect(refreshAfter.statusCode, HttpStatus.unauthorized);
      },
    );

    test(
      'login returns 401 on unknown user, 400 on JSON arrays/wrong types, and 503 on HashingOverloadException',
      () async {
        final missingRes = await frogAuth.login(
          _TestRequestContext(
            Request.post(
              Uri.parse('https://example.com/login'),
              headers: {'content-type': 'application/json'},
              body: jsonEncode({
                'user_id': 'unknown@example.com',
                'password': 'Password123!',
              }),
            ),
          ),
        );
        expect(missingRes.statusCode, HttpStatus.unauthorized);
        expect(missingRes.headers['www-authenticate'], 'Bearer');

        for (final badBody in ['[]', '{"user_id":123,"password":"p"}']) {
          final badRes = await frogAuth.login(
            _TestRequestContext(
              Request.post(
                Uri.parse('https://example.com/login'),
                headers: {'content-type': 'application/json'},
                body: badBody,
              ),
            ),
          );
          expect(badRes.statusCode, HttpStatus.badRequest);
        }

        final mockCreds = _MockCredentials();
        final mockTokens = _MockTokens();
        final mockRoles = _MockRoles();
        when(
          () => mockCreds.verifyCredentials(any(), any()),
        ).thenThrow(const HashingOverloadException());
        final overloaded = AuthFrog(
          tokens: mockTokens,
          credentials: mockCreds,
          roles: mockRoles,
        );
        final res503 = await overloaded.login(
          _TestRequestContext(
            Request.post(
              Uri.parse('https://example.com/login'),
              headers: {'content-type': 'application/json'},
              body: jsonEncode({
                'user_id': 'alice@example.com',
                'password': 'Password123!',
              }),
            ),
          ),
        );
        expect(res503.statusCode, HttpStatus.serviceUnavailable);
      },
    );

    test(
      'malformed JSON logs omit secret passwords and updatePassword handles FormatException cleanly',
      () async {
        final records = <LogRecord>[];
        final sub = Logger.root.onRecord.listen(records.add);
        addTearDown(sub.cancel);

        const secretPassword = 'SUPER_SECRET_FROG_PASS_999';
        final loginRes = await frogAuth.login(
          _TestRequestContext(
            Request.post(
              Uri.parse('https://example.com/login'),
              headers: {'content-type': 'application/json'},
              body: '{"user_id":"alice","password":"$secretPassword"',
            ),
          ),
        );
        expect(loginRes.statusCode, HttpStatus.badRequest);

        final updateRes = await frogAuth.updatePassword(
          _TestRequestContext(
            Request.post(
              Uri.parse('https://example.com/updatePassword'),
              headers: {'content-type': 'application/json'},
              body: '{"old_password":"$secretPassword"',
            ),
            {User: const User(id: 'alice')},
          ),
        );
        expect(updateRes.statusCode, HttpStatus.badRequest);

        final combined = records
            .map((r) => '${r.message} ${r.error ?? ''}')
            .join('\n');
        expect(combined, isNot(contains(secretPassword)));
      },
    );

    test(
      'supports case-insensitive Bearer middleware, tempTokenMiddleware, and no-store headers',
      () async {
        final set = await tokens.mintTokens('alice@example.com');
        final temp = await tokens.generateTempToken(set.accessToken);

        // Case-insensitive Bearer in middleware.
        final protected = frogAuth.middleware()(
          (ctx) => Response(body: ctx.read<User>().id),
        );
        final okRes = await protected(
          _TestRequestContext(
            Request.get(
              Uri.parse('https://example.com/me'),
              headers: {'authorization': 'bEaReR ${set.accessToken}'},
            ),
          ),
        );
        expect(okRes.statusCode, HttpStatus.ok);
        expect(await okRes.body(), 'alice@example.com');

        // Standard middleware rejects temp token.
        final rejectTemp = await protected(
          _TestRequestContext(
            Request.get(
              Uri.parse('https://example.com/me'),
              headers: {'authorization': 'Bearer $temp'},
            ),
          ),
        );
        expect(rejectTemp.statusCode, HttpStatus.unauthorized);

        // Dedicated tempTokenMiddleware consumes temp token once and rejects access token.
        final tempRoute = frogAuth.tempTokenMiddleware()(
          (ctx) => Response(body: ctx.read<User>().id),
        );
        final rejectAccess = await tempRoute(
          _TestRequestContext(
            Request.post(
              Uri.parse('https://example.com/temp-action'),
              headers: {'authorization': 'Bearer ${set.accessToken}'},
            ),
          ),
        );
        expect(rejectAccess.statusCode, HttpStatus.unauthorized);

        final okTemp = await tempRoute(
          _TestRequestContext(
            Request.post(
              Uri.parse('https://example.com/temp-action'),
              headers: {'authorization': 'bearer $temp'},
            ),
          ),
        );
        expect(okTemp.statusCode, HttpStatus.ok);

        final replayTemp = await tempRoute(
          _TestRequestContext(
            Request.post(
              Uri.parse('https://example.com/temp-action'),
              headers: {'authorization': 'Bearer $temp'},
            ),
          ),
        );
        expect(replayTemp.statusCode, HttpStatus.unauthorized);

        // Security headers on token response.
        await credentials.registerUser('bob@example.com', 'Password123!');
        final loginOk = await frogAuth.login(
          _TestRequestContext(
            Request.post(
              Uri.parse('https://example.com/login'),
              headers: {'content-type': 'application/json'},
              body: jsonEncode({
                'user_id': 'bob@example.com',
                'password': 'Password123!',
              }),
            ),
          ),
        );
        expect(loginOk.statusCode, HttpStatus.ok);
        expect(loginOk.headers['cache-control'], 'no-store');
        expect(loginOk.headers['pragma'], 'no-cache');
        expect(loginOk.headers['x-content-type-options'], 'nosniff');
      },
    );
  });
}
