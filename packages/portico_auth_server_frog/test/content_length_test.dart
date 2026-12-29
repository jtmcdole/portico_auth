import 'dart:convert';
import 'dart:io';

import 'package:dart_frog/dart_frog.dart';
import 'package:mocktail/mocktail.dart';
import 'package:portico_auth_credentials/portico_auth_credentials.dart';
import 'package:portico_auth_roles/portico_auth_roles.dart';
import 'package:portico_auth_server_frog/src/portico_auth_frog.dart';
import 'package:portico_auth_tokens/portico_auth_tokens.dart';
import 'package:test/test.dart';

class MockAuthTokensManager extends Mock implements AuthTokensManager {}

class MockAuthCredentialsManager extends Mock
    implements AuthCredentialsManager {}

class MockAuthRoleManager extends Mock implements AuthRoleManager {}

class MockRequestContext extends Mock implements RequestContext {}

class MockRequest extends Mock implements Request {}

class MockAuthTokensStorageAdapter extends Mock
    implements AuthTokensStorageAdapter {}

void main() {
  group('AuthFrog Content-Length Checks', () {
    late MockAuthTokensManager tokens;
    late MockAuthCredentialsManager credentials;
    late MockAuthRoleManager roles;
    late MockAuthTokensStorageAdapter tokenStorage;
    late AuthFrog authFrog;
    late MockRequestContext context;
    late MockRequest request;

    setUp(() {
      tokens = MockAuthTokensManager();
      credentials = MockAuthCredentialsManager();
      roles = MockAuthRoleManager();
      tokenStorage = MockAuthTokensStorageAdapter();

      when(() => tokens.storage).thenReturn(tokenStorage);

      authFrog = AuthFrog(
        tokens: tokens,
        credentials: credentials,
        roles: roles,
      );
      context = MockRequestContext();
      request = MockRequest();
      when(() => context.request).thenReturn(request);
      when(() => request.method).thenReturn(HttpMethod.post);
    });

    void setUpRequestWithLength(int length) {
      when(() => request.headers).thenReturn({
        'content-type': 'application/json',
        'content-length': '$length',
      });
      when(
        () => request.bytes(),
      ).thenAnswer((_) => Stream<List<int>>.value(utf8.encode('{}')));
    }

    void setUpEmptyChunkedRequest() {
      when(
        () => request.headers,
      ).thenReturn({'content-type': 'application/json'});
      when(() => request.bytes()).thenAnswer((_) => const Stream.empty());
    }

    group('login', () {
      test('returns BadRequest when chunked stream is empty', () async {
        setUpEmptyChunkedRequest();
        final response = await authFrog.login(context);
        expect(response.statusCode, HttpStatus.badRequest);
      });

      test('returns 413 when Content-Length > 10KB', () async {
        setUpRequestWithLength(10241);
        final response = await authFrog.login(context);
        expect(response.statusCode, HttpStatus.requestEntityTooLarge);
      });

      test('proceeds when Content-Length is valid', () async {
        setUpRequestWithLength(2);
        final response = await authFrog.login(context);
        verify(() => request.bytes()).called(1);
        expect(response.statusCode, HttpStatus.badRequest);
      });
    });

    group('register', () {
      test('returns BadRequest when chunked stream is empty', () async {
        setUpEmptyChunkedRequest();
        final response = await authFrog.register(context);
        expect(response.statusCode, HttpStatus.badRequest);
      });

      test('returns 413 when Content-Length > 10KB', () async {
        setUpRequestWithLength(10241);
        final response = await authFrog.register(context);
        expect(response.statusCode, HttpStatus.requestEntityTooLarge);
      });

      test('proceeds when Content-Length is valid', () async {
        setUpRequestWithLength(2);
        final response = await authFrog.register(context);
        verify(() => request.bytes()).called(1);
        expect(response.statusCode, HttpStatus.badRequest);
      });
    });

    group('refresh', () {
      test('returns BadRequest when chunked stream is empty', () async {
        setUpEmptyChunkedRequest();
        final response = await authFrog.refresh(context);
        expect(response.statusCode, HttpStatus.badRequest);
      });

      test('returns 413 when Content-Length > 10KB', () async {
        setUpRequestWithLength(10241);
        final response = await authFrog.refresh(context);
        expect(response.statusCode, HttpStatus.requestEntityTooLarge);
      });

      test('proceeds when Content-Length is valid', () async {
        setUpRequestWithLength(2);
        final response = await authFrog.refresh(context);
        verify(() => request.bytes()).called(1);
        expect(response.statusCode, HttpStatus.badRequest);
      });
    });
  });
}
