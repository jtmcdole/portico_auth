import 'dart:convert';
import 'package:portico_auth_client/src/exceptions.dart';
import 'package:portico_auth_client/src/network.dart';
import 'package:http/http.dart' as http;
import 'package:mocktail/mocktail.dart';
import 'package:test/test.dart';

class MockHttpClient extends Mock implements http.Client {}

class FakeBaseRequest extends Fake implements http.BaseRequest {}

http.StreamedResponse _streamed(String body, int statusCode) {
  return http.StreamedResponse(Stream.value(utf8.encode(body)), statusCode);
}

void main() {
  setUpAll(() {
    registerFallbackValue(FakeBaseRequest());
  });

  group('AuthNetworkClient', () {
    late MockHttpClient httpClient;
    late AuthNetworkClient networkClient;
    final baseUrl = Uri.parse('https://localhost:8080');

    setUp(() {
      httpClient = MockHttpClient();
      networkClient = AuthNetworkClient(
        httpClient,
        loginUrl: baseUrl.resolve('/login'),
        registerUrl: baseUrl.resolve('/register'),
        refreshUrl: baseUrl.resolve('/refresh'),
        logoutUrl: baseUrl.resolve('/logout'),
        updatePasswordUrl: baseUrl.resolve('/updatePassword'),
      );
    });

    test('login returns token map on success', () async {
      http.Request? sent;
      when(() => httpClient.send(any())).thenAnswer((inv) async {
        sent = inv.positionalArguments.first as http.Request;
        return _streamed(
          jsonEncode({'access_token': 'at', 'refresh_token': 'rt'}),
          200,
        );
      });

      final result = await networkClient.login('test@test.com', 'pass');

      expect(result['access_token'], equals('at'));
      expect(result['refresh_token'], equals('rt'));
      expect(sent?.method, equals('POST'));
      expect(sent?.url, equals(baseUrl.replace(path: '/login')));
      expect(sent?.followRedirects, isFalse);
      expect(sent?.headers['content-type'], equals('application/json'));
      expect(
        sent?.body,
        equals(jsonEncode({'user_id': 'test@test.com', 'password': 'pass'})),
      );
    });

    test('login throws AuthInvalidCredentialsException on 401', () async {
      when(
        () => httpClient.send(any()),
      ).thenAnswer((_) async => _streamed('Unauthorized', 401));

      expect(
        () => networkClient.login('test@test.com', 'pass'),
        throwsA(isA<AuthInvalidCredentialsException>()),
      );
    });

    test('register throws AuthUserAlreadyExistsException on 409', () async {
      when(
        () => httpClient.send(any()),
      ).thenAnswer((_) async => _streamed('Conflict', 409));

      expect(
        () => networkClient.register('test@test.com', 'pass'),
        throwsA(isA<AuthUserAlreadyExistsException>()),
      );
    });

    test('refresh returns new tokens', () async {
      when(() => httpClient.send(any())).thenAnswer(
        (_) async => _streamed(jsonEncode({'access_token': 'new_at'}), 200),
      );

      final result = await networkClient.refresh('old_rt');
      expect(result['access_token'], equals('new_at'));
    });

    test('generic 500 error throws AuthServerException', () async {
      when(
        () => httpClient.send(any()),
      ).thenAnswer((_) async => _streamed('Internal Server Error', 500));

      expect(
        () => networkClient.refresh('rt'),
        throwsA(
          isA<AuthServerException>().having(
            (e) => e.statusCode,
            'statusCode',
            500,
          ),
        ),
      );
    });

    test('logout attempts to release tokens', () async {
      http.Request? sent;
      when(() => httpClient.send(any())).thenAnswer((inv) async {
        sent = inv.positionalArguments.first as http.Request;
        throw 'best effort';
      });
      await expectLater(networkClient.logout('1234'), completes);
      expect(sent?.url, equals(baseUrl.replace(path: '/logout')));
      expect(sent?.followRedirects, isFalse);
      expect(sent?.headers['content-type'], equals('application/json'));
      expect(sent?.body, equals(jsonEncode({'refresh_token': '1234'})));
    });

    test('updatePassword sends correct body and headers', () async {
      http.Request? sent;
      when(() => httpClient.send(any())).thenAnswer((inv) async {
        sent = inv.positionalArguments.first as http.Request;
        return _streamed('{}', 200);
      });

      final headers = {'Authorization': 'Bearer token'};
      await networkClient.updatePassword(
        'old-pass',
        'new-pass',
        headers: headers,
      );

      expect(sent?.url, equals(baseUrl.resolve('/updatePassword')));
      expect(sent?.followRedirects, isFalse);
      expect(sent?.headers['Authorization'], equals('Bearer token'));
      expect(sent?.headers['content-type'], equals('application/json'));
      expect(
        sent?.body,
        equals(
          jsonEncode({'old_password': 'old-pass', 'new_password': 'new-pass'}),
        ),
      );
    });

    test('closes internally allocated client', () {
      networkClient = AuthNetworkClient(
        httpClient,
        loginUrl: baseUrl.resolve('login'),
        registerUrl: baseUrl.resolve('register'),
        refreshUrl: baseUrl.resolve('refresh'),
        logoutUrl: baseUrl.resolve('logout'),
        updatePasswordUrl: baseUrl.resolve('/updatePassword'),
        needsClosing: true,
      );
      networkClient.close();
      verify(() => httpClient.close()).called(1);
    });
  });
}
