import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:clock/clock.dart';
import 'package:http/http.dart' as http;
import 'package:mocktail/mocktail.dart';
import 'package:portico_auth_client/portico_auth_client.dart';
import 'package:portico_auth_client/src/network.dart';
import 'package:portico_auth_tokens/portico_auth_tokens.dart';
import 'package:test/test.dart';

class _MockNetworkClient extends Mock implements AuthNetworkClient {}

class _MockHttpClient extends Mock implements http.Client {}

class _FakeBaseRequest extends Fake implements http.BaseRequest {}

class _FixedRandom implements Random {
  final int _value;
  _FixedRandom(this._value);

  @override
  int nextInt(int max) => _value < max ? _value : max - 1;

  @override
  bool nextBool() => false;

  @override
  double nextDouble() => 0;
}

class _DelayedTokenStorage implements TokenStorage {
  TokenSet? stored;
  final Completer<TokenSet?> loadCompleter;
  int clearCount = 0;

  _DelayedTokenStorage(this.stored, this.loadCompleter);

  @override
  Future<void> save(TokenSet tokens) async {
    stored = tokens;
  }

  @override
  Future<TokenSet?> load() => loadCompleter.future;

  @override
  Future<void> clear() async {
    clearCount++;
    stored = null;
  }
}

String _jwt({required String sub, required DateTime expires}) {
  final header = base64Url.encode(utf8.encode(jsonEncode({'alg': 'ES256'})));
  final payload = base64Url.encode(
    utf8.encode(
      jsonEncode({
        'sub': sub,
        'name': sub,
        'exp': expires.toUtc().millisecondsSinceEpoch ~/ 1000,
      }),
    ),
  );
  return '$header.$payload.sig';
}

final _baseHttps = Uri.parse('https://auth.example.com/');

AuthClient _createClient({
  required TokenStorage storage,
  required AuthNetworkClient networkClient,
  Clock clock = const Clock(),
  Random? random,
  void Function(AuthState)? onAuthStateChanged,
}) {
  return AuthClient(
    loginUrl: _baseHttps.resolve('login'),
    registerUrl: _baseHttps.resolve('register'),
    refreshUrl: _baseHttps.resolve('refresh'),
    logoutUrl: _baseHttps.resolve('logout'),
    updatePasswordUrl: _baseHttps.resolve('updatePassword'),
    storage: storage,
    networkClient: networkClient,
    clock: clock,
    random: random ?? _FixedRandom(0),
    onAuthStateChanged: onAuthStateChanged ?? (_) {},
  );
}

void main() {
  setUpAll(() {
    registerFallbackValue(_FakeBaseRequest());
  });

  group('Session epoch isolation against in-flight refreshes', () {
    test(
      'in-flight refresh resolving after logout does not resurrect session or storage',
      () async {
        final now = DateTime.utc(2025, 6, 1, 12, 0, 0);
        final storage = InMemoryTokenStorage();
        final mockNetwork = _MockNetworkClient();
        when(() => mockNetwork.logout(any())).thenAnswer((_) async {});

        // 8 minutes left: inside grace period (jitter 0 => 5 min? Wait: with
        // jitter 4 min => deadline 9 min before expiry => 8 min left triggers
        // background refresh without blocking).
        final expires = now.add(const Duration(minutes: 8));
        final initialTokens = TokenSet(
          name: 'Alice',
          accessToken: _jwt(sub: 'alice@example.com', expires: expires),
          refreshToken: 'rt-alice-1',
          expirationDate: expires,
        );
        await storage.save(initialTokens);

        final refreshCompleter = Completer<Map<String, dynamic>>();
        when(
          () => mockNetwork.refresh('rt-alice-1'),
        ).thenAnswer((_) => refreshCompleter.future);

        final client = _createClient(
          storage: storage,
          networkClient: mockNetwork,
          clock: Clock.fixed(now),
          random: _FixedRandom(4 * 60 * 1000), // deadline = exp - 9 min
        );
        addTearDown(client.close);
        await client.ready;
        expect(client.state, isA<Authenticated>());

        // Logout while refresh is still in flight.
        await client.logout();
        expect(client.state, isA<Unauthenticated>());
        expect(await storage.load(), isNull);

        // Now resolve the stale in-flight refresh.
        final staleNextExp = now.add(const Duration(hours: 1));
        refreshCompleter.complete(
          TokenSet(
            name: 'Alice',
            accessToken: _jwt(sub: 'alice@example.com', expires: staleNextExp),
            refreshToken: 'rt-alice-2',
            expirationDate: staleNextExp,
          ).toJson(),
        );
        await Future<void>.delayed(const Duration(milliseconds: 20));

        expect(client.state, isA<Unauthenticated>());
        expect(await storage.load(), isNull);
      },
    );

    test(
      'in-flight refresh resolving after updatePassword does not resurrect session',
      () async {
        final now = DateTime.utc(2025, 6, 1, 12, 0, 0);
        final storage = InMemoryTokenStorage();
        final mockNetwork = _MockNetworkClient();
        when(() => mockNetwork.logout(any())).thenAnswer((_) async {});
        when(
          () => mockNetwork.updatePassword(
            any(),
            any(),
            headers: any(named: 'headers'),
          ),
        ).thenAnswer((_) async {});

        final expires = now.add(const Duration(minutes: 8));
        await storage.save(
          TokenSet(
            name: 'Alice',
            accessToken: _jwt(sub: 'alice@example.com', expires: expires),
            refreshToken: 'rt-alice-1',
            expirationDate: expires,
          ),
        );

        final refreshCompleter = Completer<Map<String, dynamic>>();
        when(
          () => mockNetwork.refresh('rt-alice-1'),
        ).thenAnswer((_) => refreshCompleter.future);

        final client = _createClient(
          storage: storage,
          networkClient: mockNetwork,
          clock: Clock.fixed(now),
          random: _FixedRandom(4 * 60 * 1000),
        );
        addTearDown(client.close);
        await client.ready;

        await client.updatePassword('OldPass1!', 'NewPass2!');
        expect(client.state, isA<Unauthenticated>());
        expect(await storage.load(), isNull);

        // Stale refresh resolves after password update completed.
        final nextExp = now.add(const Duration(hours: 1));
        refreshCompleter.complete(
          TokenSet(
            name: 'Alice',
            accessToken: _jwt(sub: 'alice@example.com', expires: nextExp),
            refreshToken: 'rt-alice-stale',
            expirationDate: nextExp,
          ).toJson(),
        );
        await Future<void>.delayed(const Duration(milliseconds: 20));

        expect(client.state, isA<Unauthenticated>());
        expect(await storage.load(), isNull);
      },
    );

    test(
      'in-flight refresh for previous user does not overwrite newly logged-in user',
      () async {
        final now = DateTime.utc(2025, 6, 1, 12, 0, 0);
        final storage = InMemoryTokenStorage();
        final mockNetwork = _MockNetworkClient();
        when(() => mockNetwork.logout(any())).thenAnswer((_) async {});

        final aliceExp = now.add(const Duration(minutes: 8));
        await storage.save(
          TokenSet(
            name: 'Alice',
            accessToken: _jwt(sub: 'alice@example.com', expires: aliceExp),
            refreshToken: 'rt-alice',
            expirationDate: aliceExp,
          ),
        );

        final aliceRefreshCompleter = Completer<Map<String, dynamic>>();
        when(
          () => mockNetwork.refresh('rt-alice'),
        ).thenAnswer((_) => aliceRefreshCompleter.future);

        final bobExp = now.add(const Duration(hours: 1));
        final bobToken = _jwt(sub: 'bob@example.com', expires: bobExp);
        when(
          () => mockNetwork.login('bob@example.com', 'BobPass1!'),
        ).thenAnswer(
          (_) async => TokenSet(
            name: 'Bob',
            accessToken: bobToken,
            refreshToken: 'rt-bob',
            expirationDate: bobExp,
          ).toJson(),
        );

        final client = _createClient(
          storage: storage,
          networkClient: mockNetwork,
          clock: Clock.fixed(now),
          random: _FixedRandom(4 * 60 * 1000),
        );
        addTearDown(client.close);
        await client.ready;

        // Switch user to Bob while Alice's refresh is still in flight.
        await client.login('bob@example.com', 'BobPass1!');
        expect((client.state as Authenticated).user.id, 'bob@example.com');

        // Alice's stale refresh completes later.
        aliceRefreshCompleter.complete(
          TokenSet(
            name: 'Alice',
            accessToken: _jwt(
              sub: 'alice@example.com',
              expires: now.add(const Duration(hours: 1)),
            ),
            refreshToken: 'rt-alice-2',
            expirationDate: now.add(const Duration(hours: 1)),
          ).toJson(),
        );
        await Future<void>.delayed(const Duration(milliseconds: 20));

        expect((client.state as Authenticated).user.id, 'bob@example.com');
        expect((await storage.load())?.refreshToken, 'rt-bob');
      },
    );

    test(
      'in-flight refresh resolving after close does not persist tokens or notify listeners',
      () async {
        final now = DateTime.utc(2025, 6, 1, 12, 0, 0);
        final storage = InMemoryTokenStorage();
        final mockNetwork = _MockNetworkClient();
        when(() => mockNetwork.logout(any())).thenAnswer((_) async {});
        when(() => mockNetwork.close()).thenReturn(null);

        final expires = now.add(const Duration(minutes: 8));
        await storage.save(
          TokenSet(
            name: 'Alice',
            accessToken: _jwt(sub: 'alice@example.com', expires: expires),
            refreshToken: 'rt-alice',
            expirationDate: expires,
          ),
        );

        final refreshCompleter = Completer<Map<String, dynamic>>();
        when(
          () => mockNetwork.refresh('rt-alice'),
        ).thenAnswer((_) => refreshCompleter.future);

        final statesAfterClose = <AuthState>[];
        var closed = false;
        final client = _createClient(
          storage: storage,
          networkClient: mockNetwork,
          clock: Clock.fixed(now),
          random: _FixedRandom(4 * 60 * 1000),
          onAuthStateChanged: (s) {
            if (closed) statesAfterClose.add(s);
          },
        );
        await client.ready;

        closed = true;
        client.close();
        await storage.clear();

        refreshCompleter.complete(
          TokenSet(
            name: 'Alice',
            accessToken: _jwt(
              sub: 'alice@example.com',
              expires: now.add(const Duration(hours: 1)),
            ),
            refreshToken: 'rt-alice-after-close',
            expirationDate: now.add(const Duration(hours: 1)),
          ).toJson(),
        );
        await Future<void>.delayed(const Duration(milliseconds: 20));

        expect(statesAfterClose, isEmpty);
        expect(await storage.load(), isNull);
      },
    );

    test(
      'updatePassword during proactive refresh grace window does not trigger background refresh',
      () async {
        var now = DateTime.utc(2025, 6, 1, 12, 0, 0);
        final storage = InMemoryTokenStorage();
        final mockNetwork = _MockNetworkClient();
        when(() => mockNetwork.logout(any())).thenAnswer((_) async {});
        when(
          () => mockNetwork.updatePassword(
            any(),
            any(),
            headers: any(named: 'headers'),
          ),
        ).thenAnswer((_) async {});

        final expires = now.add(const Duration(minutes: 30));
        final accessToken = _jwt(sub: 'alice@example.com', expires: expires);
        await storage.save(
          TokenSet(
            name: 'Alice',
            accessToken: accessToken,
            refreshToken: 'rt-alice',
            expirationDate: expires,
          ),
        );

        final client = _createClient(
          storage: storage,
          networkClient: mockNetwork,
          clock: Clock(() => now),
          random: _FixedRandom(5 * 60 * 1000), // deadline = exp - 10 min
        );
        addTearDown(client.close);
        await client.ready;

        // Advance into the proactive grace window (7 minutes before expiry).
        now = now.add(const Duration(minutes: 23));

        await client.updatePassword('OldPass1!', 'NewPass2!');

        verifyNever(() => mockNetwork.refresh(any()));
        verify(
          () => mockNetwork.updatePassword(
            'OldPass1!',
            'NewPass2!',
            headers: {'Authorization': 'Bearer $accessToken'},
          ),
        ).called(1);
        expect(client.state, isA<Unauthenticated>());
        expect(await storage.load(), isNull);
      },
    );

    test(
      'updatePassword refreshes first when the access token is already expired',
      () async {
        final now = DateTime.utc(2025, 6, 1, 12, 0, 0);
        final storage = InMemoryTokenStorage();
        final mockNetwork = _MockNetworkClient();
        when(() => mockNetwork.logout(any())).thenAnswer((_) async {});
        when(
          () => mockNetwork.updatePassword(
            any(),
            any(),
            headers: any(named: 'headers'),
          ),
        ).thenAnswer((_) async {});

        final expired = now.subtract(const Duration(minutes: 1));
        final refreshedExp = now.add(const Duration(hours: 1));
        final refreshedJwt = _jwt(
          sub: 'alice@example.com',
          expires: refreshedExp,
        );
        await storage.save(
          TokenSet(
            name: 'Alice',
            accessToken: _jwt(sub: 'alice@example.com', expires: expired),
            refreshToken: 'rt-expired-at',
            expirationDate: expired,
          ),
        );

        final refreshGate = Completer<Map<String, dynamic>>();
        when(
          () => mockNetwork.refresh('rt-expired-at'),
        ).thenAnswer((_) => refreshGate.future);

        final client = _createClient(
          storage: storage,
          networkClient: mockNetwork,
          clock: Clock.fixed(now),
        );
        addTearDown(client.close);
        await client.ready;

        // Complete any initial background refresh with a fresh token after
        // calling updatePassword so updatePassword must refresh before posting.
        final nextRefreshExp = now.add(const Duration(hours: 1));
        when(() => mockNetwork.refresh('rt-expired-at')).thenAnswer(
          (_) async => TokenSet(
            name: 'Alice',
            accessToken: refreshedJwt,
            refreshToken: 'rt-fresh',
            expirationDate: nextRefreshExp,
          ).toJson(),
        );

        await client.updatePassword('OldPass1!', 'NewPass2!');

        verify(
          () => mockNetwork.updatePassword(
            'OldPass1!',
            'NewPass2!',
            headers: {'Authorization': 'Bearer $refreshedJwt'},
          ),
        ).called(1);
        expect(client.state, isA<Unauthenticated>());
        expect(await storage.load(), isNull);
      },
    );

    test(
      'logout called during async startup load revokes stored token and stays Unauthenticated',
      () async {
        final now = DateTime.utc(2025, 6, 1, 12, 0, 0);
        final stored = TokenSet(
          name: 'Alice',
          accessToken: _jwt(
            sub: 'alice@example.com',
            expires: now.add(const Duration(hours: 1)),
          ),
          refreshToken: 'rt-persisted-startup',
          expirationDate: now.add(const Duration(hours: 1)),
        );
        final loadCompleter = Completer<TokenSet?>();
        final delayedStorage = _DelayedTokenStorage(stored, loadCompleter);
        final mockNetwork = _MockNetworkClient();
        when(() => mockNetwork.logout(any())).thenAnswer((_) async {});

        final client = _createClient(
          storage: delayedStorage,
          networkClient: mockNetwork,
          clock: Clock.fixed(now),
        );
        addTearDown(client.close);

        // Call logout before _storage.load() completes.
        final logoutFuture = client.logout();
        loadCompleter.complete(stored);
        await logoutFuture;
        await client.ready;

        verify(() => mockNetwork.logout('rt-persisted-startup')).called(1);
        expect(client.state, isA<Unauthenticated>());
        expect(delayedStorage.stored, isNull);
      },
    );
  });

  group('UTC expiry normalization and transport hardening', () {
    test(
      'compares timezone-offset TokenSet expiration dates accurately against UTC clock',
      () async {
        final utcNow = DateTime.utc(2025, 6, 1, 12, 0, 0);
        final storage = InMemoryTokenStorage();
        final mockNetwork = _MockNetworkClient();
        when(() => mockNetwork.logout(any())).thenAnswer((_) async {});

        // 15:00:00+02:00 == 13:00:00Z (60 min remaining -> should NOT refresh).
        final validOffsetToken = TokenSet.fromJson({
          'name': 'Alice',
          'access_token': _jwt(
            sub: 'alice@example.com',
            expires: DateTime.utc(2025, 6, 1, 13, 0, 0),
          ),
          'refresh_token': 'rt-utc',
          'expiration_date': '2025-06-01T15:00:00+02:00',
        });
        await storage.save(validOffsetToken);

        final client = _createClient(
          storage: storage,
          networkClient: mockNetwork,
          clock: Clock.fixed(utcNow),
        );
        addTearDown(client.close);

        final headers = await client.httpHeaders();
        expect(
          headers['Authorization'],
          'Bearer ${validOffsetToken.accessToken}',
        );
        verifyNever(() => mockNetwork.refresh(any()));
      },
    );

    test(
      'rejects http:// endpoint URIs by default and allows them only with allowInsecureHttp: true',
      () {
        final httpBase = Uri.parse('http://example.com/');
        final httpsBase = Uri.parse('https://example.com/');
        final httpClient = _MockHttpClient();

        // AuthNetworkClient rejects http:// by default.
        expect(
          () => AuthNetworkClient(
            httpClient,
            loginUrl: httpBase.resolve('login'),
            registerUrl: httpsBase.resolve('register'),
            refreshUrl: httpsBase.resolve('refresh'),
            logoutUrl: httpsBase.resolve('logout'),
            updatePasswordUrl: httpsBase.resolve('updatePassword'),
          ),
          throwsArgumentError,
        );

        // AuthClient rejects http:// by default.
        expect(
          () => AuthClient(
            loginUrl: httpBase.resolve('login'),
            registerUrl: httpsBase.resolve('register'),
            refreshUrl: httpsBase.resolve('refresh'),
            logoutUrl: httpsBase.resolve('logout'),
            updatePasswordUrl: httpsBase.resolve('updatePassword'),
            client: httpClient,
          ),
          throwsArgumentError,
        );

        // Opting in allows http://.
        final allowedClient = AuthClient(
          loginUrl: httpBase.resolve('login'),
          registerUrl: httpBase.resolve('register'),
          refreshUrl: httpBase.resolve('refresh'),
          logoutUrl: httpBase.resolve('logout'),
          updatePasswordUrl: httpBase.resolve('updatePassword'),
          client: httpClient,
          allowInsecureHttp: true,
        );
        allowedClient.close();
      },
    );

    test(
      'disables HTTP redirects, rejects 307/308 responses, and handles non-JSON error bodies safely',
      () async {
        final httpClient = _MockHttpClient();
        final captured = <http.BaseRequest>[];

        final network = AuthNetworkClient(
          httpClient,
          loginUrl: _baseHttps.resolve('login'),
          registerUrl: _baseHttps.resolve('register'),
          refreshUrl: _baseHttps.resolve('refresh'),
          logoutUrl: _baseHttps.resolve('logout'),
          updatePasswordUrl: _baseHttps.resolve('updatePassword'),
        );

        // 307 and 308 redirects must not be followed and must fail with AuthServerException.
        for (final redirectCode in [307, 308]) {
          captured.clear();
          when(() => httpClient.send(any())).thenAnswer((inv) async {
            final req = inv.positionalArguments.first as http.BaseRequest;
            captured.add(req);
            return http.StreamedResponse(
              Stream.value(utf8.encode('Redirecting')),
              redirectCode,
              headers: {'location': 'http://evil.example.com/steal'},
            );
          });

          await expectLater(
            () => network.login('alice@example.com', 'Password123!'),
            throwsA(
              isA<AuthServerException>().having(
                (e) => e.statusCode,
                'code',
                redirectCode,
              ),
            ),
          );
          expect(captured.single.followRedirects, isFalse);
          expect(captured.single.headers['content-type'], 'application/json');
        }

        // Plain-text 400 with null reasonPhrase must throw AuthServerException (not TypeError).
        when(() => httpClient.send(any())).thenAnswer(
          (_) async => http.StreamedResponse(
            Stream.value(utf8.encode('Bad Request plain text')),
            400,
          ),
        );
        await expectLater(
          () => network.login('alice@example.com', 'Password123!'),
          throwsA(
            isA<AuthServerException>().having((e) => e.statusCode, 'code', 400),
          ),
        );

        // HTML 502 with null reasonPhrase must throw AuthServerException (not TypeError).
        when(() => httpClient.send(any())).thenAnswer(
          (_) async => http.StreamedResponse(
            Stream.value(
              utf8.encode('<html><body>502 Bad Gateway</body></html>'),
            ),
            502,
          ),
        );
        await expectLater(
          () => network.refresh('rt-1'),
          throwsA(
            isA<AuthServerException>().having((e) => e.statusCode, 'code', 502),
          ),
        );

        // JSON array error payload must not throw TypeError.
        when(() => httpClient.send(any())).thenAnswer(
          (_) async => http.StreamedResponse(
            Stream.value(utf8.encode('["unexpected","array"]')),
            400,
          ),
        );
        await expectLater(
          () => network.login('alice@example.com', 'Password123!'),
          throwsA(
            isA<AuthServerException>().having((e) => e.statusCode, 'code', 400),
          ),
        );
      },
    );

    test(
      'enforces requestTimeout without wedging subsequent refresh calls',
      () async {
        final now = DateTime.utc(2025, 6, 1, 12, 0, 0);
        final httpClient = _MockHttpClient();
        final storage = InMemoryTokenStorage();

        final expired = now.subtract(const Duration(minutes: 1));
        await storage.save(
          TokenSet(
            name: 'Alice',
            accessToken: _jwt(sub: 'alice@example.com', expires: expired),
            refreshToken: 'rt-1',
            expirationDate: expired,
          ),
        );

        var attempts = 0;
        final nextExp = now.add(const Duration(hours: 1));
        final nextJwt = _jwt(sub: 'alice@example.com', expires: nextExp);

        when(() => httpClient.send(any())).thenAnswer((_) {
          attempts++;
          if (attempts == 1) {
            // First attempt stalls indefinitely.
            return Completer<http.StreamedResponse>().future;
          }
          return Future.value(
            http.StreamedResponse(
              Stream.value(
                utf8.encode(
                  jsonEncode(
                    TokenSet(
                      name: 'Alice',
                      accessToken: nextJwt,
                      refreshToken: 'rt-2',
                      expirationDate: nextExp,
                    ).toJson(),
                  ),
                ),
              ),
              200,
            ),
          );
        });

        final client = AuthClient(
          loginUrl: _baseHttps.resolve('login'),
          registerUrl: _baseHttps.resolve('register'),
          refreshUrl: _baseHttps.resolve('refresh'),
          logoutUrl: _baseHttps.resolve('logout'),
          updatePasswordUrl: _baseHttps.resolve('updatePassword'),
          storage: storage,
          client: httpClient,
          clock: Clock.fixed(now),
          requestTimeout: const Duration(milliseconds: 50),
        );
        addTearDown(client.close);

        // First call times out cleanly instead of hanging forever.
        await expectLater(
          client.httpHeaders(),
          throwsA(isA<AuthNetworkException>()),
        );

        // Subsequent call must succeed (refresh completer is not wedged).
        final headers = await client.httpHeaders();
        expect(headers['Authorization'], 'Bearer $nextJwt');
        expect(attempts, 2);
      },
    );
  });
}
