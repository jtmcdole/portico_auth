import 'dart:convert';

import 'package:jose_plus/jose.dart';
import 'package:logging/logging.dart';
import 'package:mocktail/mocktail.dart';
import 'package:portico_auth_credentials/portico_auth_credentials.dart';
import 'package:portico_auth_roles/portico_auth_roles.dart';
import 'package:portico_auth_server_shelf/portico_auth_server_shelf.dart';
import 'package:portico_auth_tokens/portico_auth_tokens.dart';
import 'package:shelf/shelf.dart';
import 'package:test/test.dart';

import 'test_hasher.dart';

const _kIssuer = 'https://issuer.example.com';
const _kAudience = 'https://aud.example.com';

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
  late AuthShelf shelfAuth;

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
      hasher: ArgonTestHash(),
    );
    roleStorage = AuthRolesInMemoryStorage();
    roles = AuthRoleManager(roleStorage);
    await roles.createRole(
      name: 'admin',
      displayName: 'Admin',
      description: 'Administrator',
    );
    shelfAuth = AuthShelf(
      tokens,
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

        await shelfAuth.deleteUser('alice@example.com');

        // Re-register the same user_id via public /register and log in.
        final regRes = await shelfAuth.register(
          Request(
            'POST',
            Uri.parse('https://example.com/register'),
            headers: {'content-type': 'application/json'},
            body: jsonEncode({
              'user_id': 'alice@example.com',
              'password': 'NewPassword456!',
            }),
          ),
        );
        expect(regRes.statusCode, 201);

        final loginRes = await shelfAuth.login(
          Request(
            'POST',
            Uri.parse('https://example.com/login'),
            headers: {'content-type': 'application/json'},
            body: jsonEncode({
              'user_id': 'alice@example.com',
              'password': 'NewPassword456!',
            }),
          ),
        );
        expect(loginRes.statusCode, 200);
        final loginTokens = TokenSet.fromJson(
          jsonDecode(await loginRes.readAsString()) as Map<String, dynamic>,
        );
        final verified = await tokens.validateToken(loginTokens.accessToken);
        expect(verified.claims['roles'], isEmpty);

        // Old refresh token from before deletion must remain rejected.
        final refreshRes = await shelfAuth.refresh(
          Request(
            'POST',
            Uri.parse('https://example.com/refresh'),
            headers: {'content-type': 'application/json'},
            body: jsonEncode({'refresh_token': initial.refreshToken}),
          ),
        );
        expect(refreshRes.statusCode, 401);
      },
    );
  });

  group('Bounded body streaming and strict JSON media-type gate', () {
    test(
      'rejects streamed body exceeding maxAuthContentLength despite small Content-Length header with 413',
      () async {
        final oversized = utf8.encode(
          jsonEncode({'user_id': 'alice@example.com', 'password': 'A' * 2048}),
        );
        final request = Request(
          'POST',
          Uri.parse('https://example.com/register'),
          headers: {'content-type': 'application/json', 'content-length': '10'},
          body: Stream<List<int>>.fromIterable([
            oversized.sublist(0, 64),
            oversized.sublist(64),
          ]),
        );

        final response = await shelfAuth.register(request);
        expect(response.statusCode, 413);
        expect(response.headers['x-content-type-options'], 'nosniff');
      },
    );

    test(
      'accepts valid chunked JSON without Content-Length and rejects negative Content-Length',
      () async {
        final payload = utf8.encode(
          jsonEncode({
            'user_id': 'chunked@example.com',
            'password': 'Password123!',
          }),
        );
        final chunkedReq = Request(
          'POST',
          Uri.parse('https://example.com/register'),
          headers: {'content-type': 'Application/JSON; charset=utf-8'},
          body: Stream<List<int>>.value(payload),
        );
        final chunkedRes = await shelfAuth.register(chunkedReq);
        expect(chunkedRes.statusCode, 201);

        final negReq = Request(
          'POST',
          Uri.parse('https://example.com/register'),
          headers: {'content-type': 'application/json', 'content-length': '-1'},
          body: Stream<List<int>>.value(payload),
        );
        final negRes = await shelfAuth.register(negReq);
        expect(negRes.statusCode, 400);
      },
    );

    test(
      'rejects XML, plain text, and non-JSON Content-Type headers with 415',
      () async {
        final rejectedTypes = <String?>[
          null,
          'application/xml',
          'text/xml',
          'application/xhtml+xml',
          'text/plain',
          'application/x-www-form-urlencoded',
          'application/json-patch+json',
        ];

        for (final ct in rejectedTypes) {
          final headers = <String, String>{'content-type': ?ct};
          final body = jsonEncode({
            'user_id': 'alice@example.com',
            'password': 'Password123!',
          });

          for (final entry in [
            ('register', shelfAuth.register),
            ('login', shelfAuth.login),
            ('refresh', shelfAuth.refresh),
            ('logout', shelfAuth.logout),
          ]) {
            final res = await entry.$2(
              Request(
                'POST',
                Uri.parse('https://example.com/${entry.$1}'),
                headers: headers,
                body: body,
              ),
            );
            expect(
              res.statusCode,
              415,
              reason: '${entry.$1} should reject Content-Type "$ct" with 415',
            );
            expect(res.headers['x-content-type-options'], 'nosniff');
            expect(
              res.headers['content-type'],
              'application/json; charset=utf-8',
            );
          }
        }
      },
    );

    test(
      'returns 400 for JSON arrays or wrong field types and 503 for HashingOverloadException',
      () async {
        for (final badBody in [
          '[]',
          '"str"',
          '{"user_id":123,"password":"p"}',
        ]) {
          final res = await shelfAuth.login(
            Request(
              'POST',
              Uri.parse('https://example.com/login'),
              headers: {'content-type': 'application/json'},
              body: badBody,
            ),
          );
          expect(res.statusCode, 400);
        }

        final mockCreds = _MockCredentials();
        final mockTokens = _MockTokens();
        final mockRoles = _MockRoles();
        when(
          () => mockCreds.verifyCredentials(any(), any()),
        ).thenThrow(const HashingOverloadException());
        final overloadedShelf = AuthShelf(
          mockTokens,
          credentials: mockCreds,
          roles: mockRoles,
        );

        final res = await overloadedShelf.login(
          Request(
            'POST',
            Uri.parse('https://example.com/login'),
            headers: {'content-type': 'application/json'},
            body: jsonEncode({
              'user_id': 'alice@example.com',
              'password': 'Password123!',
            }),
          ),
        );
        expect(res.statusCode, 503);
      },
    );
  });

  group('Middleware, temp-token isolation, logging, and security headers', () {
    test(
      'rejects query-string authorization tokens, supports case-insensitive Bearer, and omits query params from logs',
      () async {
        await credentials.registerUser('alice@example.com', 'Password123!');
        final set = await tokens.mintTokens('alice@example.com');

        final records = <LogRecord>[];
        final sub = Logger.root.onRecord.listen(records.add);
        addTearDown(sub.cancel);

        final handler = shelfAuth.middleware((_) => Response.ok('ok'));

        // Query-string bearer token must be rejected with 401 and never logged.
        final queryRes = await handler(
          Request(
            'GET',
            Uri.parse(
              'https://example.com/secret?authorization=Bearer%20${set.accessToken}&q=secret_query',
            ),
          ),
        );
        expect(queryRes.statusCode, 401);
        expect(queryRes.headers['www-authenticate'], 'Bearer');
        expect(queryRes.headers['cache-control'], 'no-store');
        expect(queryRes.headers['x-content-type-options'], 'nosniff');

        // Case-insensitive Bearer header succeeds and logs only request.url.path.
        final headerRes = await handler(
          Request(
            'GET',
            Uri.parse('https://example.com/secret/path?leak=do_not_log'),
            headers: {'authorization': 'bEaReR ${set.accessToken}'},
          ),
        );
        expect(headerRes.statusCode, 200);

        final allLogs = records
            .map((r) => '${r.message} ${r.error ?? ''}')
            .join('\n');
        expect(allLogs, isNot(contains(set.accessToken)));
        expect(allLogs, isNot(contains('do_not_log')));
        expect(allLogs, contains('secret/path'));
      },
    );

    test(
      'tempTokenMiddleware accepts single-use temp tokens once and rejects standard access tokens',
      () async {
        final set = await tokens.mintTokens('alice@example.com');
        final temp = await tokens.generateTempToken(set.accessToken);
        final handler = shelfAuth.tempTokenMiddleware(
          (req) =>
              Response.ok((req.context['portico-token'] as TokenRecord).userId),
        );

        final standardRes = await handler(
          Request(
            'POST',
            Uri.parse('https://example.com/action'),
            headers: {'authorization': 'Bearer ${set.accessToken}'},
          ),
        );
        expect(standardRes.statusCode, 401);

        final firstTempRes = await handler(
          Request(
            'POST',
            Uri.parse('https://example.com/action'),
            headers: {'authorization': 'bearer $temp'},
          ),
        );
        expect(firstTempRes.statusCode, 200);
        expect(await firstTempRes.readAsString(), 'alice@example.com');

        // Replay must fail.
        final replayRes = await handler(
          Request(
            'POST',
            Uri.parse('https://example.com/action'),
            headers: {'authorization': 'Bearer $temp'},
          ),
        );
        expect(replayRes.statusCode, 401);
      },
    );

    test(
      'malformed JSON logs only FormatException.message without leaking passwords or tokens',
      () async {
        final records = <LogRecord>[];
        final sub = Logger.root.onRecord.listen(records.add);
        addTearDown(sub.cancel);

        const secretPassword = 'SUPER_SECRET_PASSWORD_987654';
        final res = await shelfAuth.login(
          Request(
            'POST',
            Uri.parse('https://example.com/login'),
            headers: {'content-type': 'application/json'},
            body: '{"user_id":"alice","password":"$secretPassword"',
          ),
        );
        expect(res.statusCode, 400);

        final allLogs = records
            .map((r) => '${r.message} ${r.error ?? ''}')
            .join('\n');
        expect(allLogs, isNot(contains(secretPassword)));
      },
    );

    test(
      'updatePassword returns 401 when unauthenticated and marks serial revoked on token-storage failure',
      () async {
        // Unauthenticated updatePassword must return 401 (not 500).
        final unauthRes = await shelfAuth.updatePassword(
          Request(
            'POST',
            Uri.parse('https://example.com/updatePassword'),
            headers: {'content-type': 'application/json'},
            body: jsonEncode({
              'old_password': 'OldPassword1!',
              'new_password': 'NewPassword2!',
            }),
          ),
        );
        expect(unauthRes.statusCode, 401);
        expect(unauthRes.headers['www-authenticate'], 'Bearer');

        // Fail-closed markSerialRevoked when invalidateAllRefreshTokens throws.
        final mockTokens = _MockTokens();
        final mockCreds = _MockCredentials();
        final mockRoles = _MockRoles();
        when(
          () => mockCreds.updatePassword('alice', 'OldPass123!', 'NewPass456!'),
        ).thenAnswer((_) async {});
        when(
          () => mockTokens.invalidateAllRefreshTokens('alice'),
        ).thenThrow(Exception('storage down'));

        final failingShelf = AuthShelf(
          mockTokens,
          credentials: mockCreds,
          roles: mockRoles,
        );
        final authedReq = Request(
          'POST',
          Uri.parse('https://example.com/updatePassword'),
          headers: {'content-type': 'application/json'},
          body: jsonEncode({
            'old_password': 'OldPass123!',
            'new_password': 'NewPass456!',
          }),
          context: {
            'portico-token': TokenRecord(
              userId: 'alice',
              name: 'dev',
              serial: 'ser-active',
              claims: const {},
            ),
          },
        );
        final failRes = await failingShelf.updatePassword(authedReq);
        expect(failRes.statusCode, 500);
        verify(() => mockTokens.markSerialRevoked('ser-active')).called(1);
      },
    );

    test(
      'generateTempToken maps AccessTokenInvalid to 401 and StateError to 429 with no-store headers',
      () async {
        final set = await tokens.mintTokens('alice@example.com');
        final temp = await tokens.generateTempToken(set.accessToken);

        // Chaining a temp token through generateTempToken returns 401 (not 500).
        final chainRes = await shelfAuth.generateTempToken(
          Request(
            'POST',
            Uri.parse('https://example.com/temp'),
            context: {'auth': temp},
          ),
        );
        expect(chainRes.statusCode, 401);

        // Exceeding maxOneTimeTokens returns 429.
        final cappedTokens = AuthTokensManager(
          signingKey,
          encryptingKey,
          AuthTokensInMemoryStorage(),
          issuer: _kIssuer,
          audience: _kAudience,
          maxOneTimeTokens: 1,
        );
        addTearDown(cappedTokens.close);
        final cappedShelf = AuthShelf(
          cappedTokens,
          credentials: credentials,
          roles: roles,
        );
        final cappedSet = await cappedTokens.mintTokens('alice@example.com');

        final first = await cappedShelf.generateTempToken(
          Request(
            'POST',
            Uri.parse('https://example.com/temp'),
            context: {'auth': cappedSet.accessToken},
          ),
        );
        expect(first.statusCode, 200);
        expect(first.headers['cache-control'], 'no-store');
        expect(first.headers['pragma'], 'no-cache');
        expect(first.headers['x-content-type-options'], 'nosniff');

        final second = await cappedShelf.generateTempToken(
          Request(
            'POST',
            Uri.parse('https://example.com/temp'),
            context: {'auth': cappedSet.accessToken},
          ),
        );
        expect(second.statusCode, 429);
      },
    );

    test(
      'rethrows HijackException, avoids leaking serial/userId or reflected XSS, and sets no-store headers',
      () async {
        // HijackException must propagate cleanly for WebSocket/SSE upgrades.
        final hijackHandler = shelfAuth.exceptionRequestHandler((_) {
          throw const HijackException();
        });
        await expectLater(
          () => hijackHandler(
            Request('GET', Uri.parse('https://example.com/ws')),
          ),
          throwsA(isA<HijackException>()),
        );

        // requiredRole must not reflect raw HTML scope strings in 403 bodies.
        final set = await tokens.mintTokens('alice@example.com');
        final xssScope = '<script>alert(1)</script>';
        final roleHandler = shelfAuth.middleware(
          shelfAuth.exceptionRequestHandler((req) {
            shelfAuth.requiredRole(req, 'admin', scope: xssScope);
            return Response.ok('ok');
          }),
        );
        final forbiddenRes = await roleHandler(
          Request(
            'GET',
            Uri.parse('https://example.com/admin'),
            headers: {'authorization': 'Bearer ${set.accessToken}'},
          ),
        );
        expect(forbiddenRes.statusCode, 403);
        expect(
          forbiddenRes.headers['content-type'],
          'application/json; charset=utf-8',
        );
        expect(forbiddenRes.headers['x-content-type-options'], 'nosniff');
        expect(await forbiddenRes.readAsString(), isNot(contains('<script>')));

        // Refresh replay error body must not leak internal serial or userId.
        await tokens.newAccessToken(set.refreshToken);
        final replayRes = await shelfAuth.refresh(
          Request(
            'POST',
            Uri.parse('https://example.com/refresh'),
            headers: {'content-type': 'application/json'},
            body: jsonEncode({'refresh_token': set.refreshToken}),
          ),
        );
        expect(replayRes.statusCode, 401);
        expect(replayRes.headers['cache-control'], 'no-store');
        expect(replayRes.headers['www-authenticate'], 'Bearer');
        final replayBody = await replayRes.readAsString();
        expect(replayBody, isNot(contains('alice@example.com')));
        expect(replayBody, isNot(contains('potential replay')));

        // Token-issuing login response includes no-store + nosniff.
        await credentials.registerUser('bob@example.com', 'Password123!');
        final loginOk = await shelfAuth.login(
          Request(
            'POST',
            Uri.parse('https://example.com/login'),
            headers: {'content-type': 'application/json'},
            body: jsonEncode({
              'user_id': 'bob@example.com',
              'password': 'Password123!',
            }),
          ),
        );
        expect(loginOk.statusCode, 200);
        expect(loginOk.headers['cache-control'], 'no-store');
        expect(loginOk.headers['pragma'], 'no-cache');
        expect(loginOk.headers['x-content-type-options'], 'nosniff');
      },
    );
  });
}
