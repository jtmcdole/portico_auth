import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dart_frog/dart_frog.dart';
import 'package:logging/logging.dart';
import 'package:portico_auth_credentials/portico_auth_credentials.dart';
import 'package:portico_auth_roles/portico_auth_roles.dart';
import 'package:portico_auth_tokens/portico_auth_tokens.dart';

import 'models/user.dart';
import 'models/user_role.dart';

const _securityHeaders = <String, Object>{
  'cache-control': 'no-store',
  'pragma': 'no-cache',
  'x-content-type-options': 'nosniff',
};

const _jsonSecurityHeaders = <String, Object>{
  'content-type': 'application/json; charset=utf-8',
  ..._securityHeaders,
};

const _unauthorizedHeaders = <String, Object>{
  ..._jsonSecurityHeaders,
  'www-authenticate': 'Bearer',
};

final class _HttpAbort implements Exception {
  final Response response;
  const _HttpAbort(this.response);
}

/// {@template portico_auth_frog}
/// A set of dart-frog handlers for Portico Authentication.
/// {@endtemplate}
class AuthFrog {
  /// {@macro portico_auth_frog}
  AuthFrog({
    required AuthTokensManager tokens,
    required AuthCredentialsManager credentials,
    required AuthRoleManager roles,
    int maxAuthContentLength = 10240,
  }) : _maxAuthContentLength = maxAuthContentLength,
       _tokens = tokens,
       _credentials = credentials,
       _roles = roles;

  final AuthTokensManager _tokens;
  final AuthCredentialsManager _credentials;
  final AuthRoleManager _roles;

  /// The maximum content-length for any auth body.
  final int _maxAuthContentLength;

  final _logger = Logger('AuthFrog');

  /// Deletes a user account and revokes all associated sessions and roles.
  ///
  /// Executes in strict fail-closed order:
  /// 1. Invalidates all refresh tokens for [userId].
  /// 2. Unassigns all roles for [userId].
  /// 3. Deletes credential records for [userId].
  Future<void> deleteUser(String userId) async {
    await _tokens.invalidateAllRefreshTokens(userId);
    await _roles.unassignAllRolesForUser(userId);
    await _credentials.deleteUser(userId);
  }

  /// Authenticates a request using a bearer [token].
  ///
  /// Returns a [User] if the token is a valid standard access token (`at+jwt`),
  /// otherwise `null`.
  Future<User?> authenticator(RequestContext context, String token) async {
    try {
      final payload = await _tokens.getPayload(token);
      return _userFromClaims(payload.jsonContent);
    } on AccessTokenInvalid {
      _logger.warning('Invalid access token');
      return null;
    } catch (e, s) {
      _logger.severe('Authentication failed', e, s);
      return null;
    }
  }

  /// Authenticates a request using a single-use temporary [token] (`temp+jwt`).
  ///
  /// Consumes the temporary token on success and rejects standard access tokens
  /// and refresh tokens.
  Future<User?> tempTokenAuthenticator(
    RequestContext context,
    String token,
  ) async {
    try {
      final record = await _tokens.validateTempToken(token);
      return _userFromClaims(record.claims);
    } on AccessTokenInvalid {
      _logger.warning('Invalid temporary token');
      return null;
    } catch (e, s) {
      _logger.severe('Temporary token authentication failed', e, s);
      return null;
    }
  }

  /// Middleware that authenticates requests with a case-insensitive
  /// `Authorization: Bearer <access_token>` header and injects [User] into the
  /// [RequestContext].
  Middleware middleware() {
    return (Handler handler) {
      return (RequestContext context) async {
        final token = _extractBearerToken(
          _header(context.request.headers, 'authorization'),
        );
        if (token == null) return _unauthorizedJson('Unauthorized');
        final user = await authenticator(context, token);
        if (user == null) return _unauthorizedJson('Unauthorized');
        return handler(context.provide<User>(() => user));
      };
    };
  }

  /// Opt-in middleware for routes authenticated by a single-use temporary
  /// token (`temp+jwt`) supplied in a case-insensitive `Authorization: Bearer`
  /// header.
  Middleware tempTokenMiddleware() {
    return (Handler handler) {
      return (RequestContext context) async {
        final token = _extractBearerToken(
          _header(context.request.headers, 'authorization'),
        );
        if (token == null) return _unauthorizedJson('Unauthorized');
        final user = await tempTokenAuthenticator(context, token);
        if (user == null) return _unauthorizedJson('Unauthorized');
        return handler(context.provide<User>(() => user));
      };
    };
  }

  /// Middleware enforcing that the authenticated [User] holds [role] for the
  /// exact [scope] (`null` for global scope).
  ///
  /// Returns `401 Unauthorized` when no [User] is present in [RequestContext],
  /// or `403 Forbidden` with a JSON error payload when the user lacks the
  /// required role/scope assignment.
  Middleware requiredRole(String role, {String? scope}) {
    return (Handler handler) {
      return (RequestContext context) async {
        final User user;
        try {
          user = context.read<User>();
        } on Object {
          return _unauthorizedJson('Unauthorized');
        }
        if (!user.hasRole(role, scope: scope)) {
          return _jsonError(HttpStatus.forbidden, 'Insufficient permissions');
        }
        return handler(context);
      };
    };
  }

  /// Handles user login.
  ///
  /// Requires `POST` with an `application/json` body containing `user_id` and
  /// `password`.
  Future<Response> login(RequestContext context) async {
    if (context.request.method != HttpMethod.post) return _methodNotAllowed();

    try {
      final body = await _readBoundedJson(context.request, 'login');
      if (body case {'user_id': String userId, 'password': String password}) {
        await _credentials.verifyCredentials(userId, password);

        final roles = await _getUserRoles(userId);

        final tokens = await _tokens.mintTokens(
          userId,
          extraClaims: {'roles': roles},
        );

        return Response(
          statusCode: HttpStatus.ok,
          body: jsonEncode(tokens),
          headers: _jsonSecurityHeaders,
        );
      }

      _logger.info('Login failed: Missing user_id or password');
      return _jsonError(HttpStatus.badRequest, 'Missing user_id or password');
    } on _HttpAbort catch (e) {
      return e.response;
    } on UserDoesNotExistException {
      _logger.info('Login failed: Invalid credentials');
      return _unauthorizedJson('Invalid user_id or password');
    } on InvalidCredentialsException {
      _logger.info('Login failed: Invalid credentials');
      return _unauthorizedJson('Invalid user_id or password');
    } on HashingOverloadException {
      _logger.warning('Login rejected: password hashing overloaded');
      return _jsonError(
        HttpStatus.serviceUnavailable,
        'Service temporarily unavailable',
      );
    } catch (e, s) {
      _logger.severe('Login failed: Internal error', e, s);
      return _jsonError(
        HttpStatus.internalServerError,
        'Internal server error',
      );
    }
  }

  Future<List<Map<String, dynamic>>> _getUserRoles(
    String userId, {
    bool includeInactive = false,
  }) async {
    final assignments = await _roles.getUserAssignments(userId);
    final roles = {
      for (final r in await _roles.listRoles(includeInactive: includeInactive))
        r.name,
    };
    return [
      for (final a in assignments)
        if (roles.contains(a.roleName)) {'role': a.roleName, 'scope': a.scope},
    ];
  }

  /// Handles user registration.
  ///
  /// Requires `POST` with an `application/json` body containing `user_id` and
  /// `password`.
  Future<Response> register(RequestContext context) async {
    if (context.request.method != HttpMethod.post) return _methodNotAllowed();

    try {
      final body = await _readBoundedJson(context.request, 'register');
      if (body case {'user_id': String userId, 'password': String password}) {
        await _credentials.registerUser(userId, password);

        // We return the user view, similar to what the authenticator returns but without roles for now
        // as a newly registered user usually has no roles unless default roles are assigned.
        // However, we should still query to be consistent.
        final rolesRaw = await _getUserRoles(userId);
        final roles = [for (final item in rolesRaw) UserRole.fromJson(item)];

        final user = User(id: userId, roles: roles, metadata: {});
        return Response(
          statusCode: HttpStatus.ok,
          body: jsonEncode(user),
          headers: _jsonSecurityHeaders,
        );
      }

      _logger.info('Registration failed: Missing user_id or password');
      return _jsonError(HttpStatus.badRequest, 'Missing user_id or password');
    } on _HttpAbort catch (e) {
      return e.response;
    } on UserAlreadyExistsException {
      _logger.info('Registration failed: User already exists');
      return _jsonError(HttpStatus.conflict, 'User already exists');
    } on InvalidCredentialsException {
      _logger.info('Registration failed: Weak password or invalid username');
      return _jsonError(
        HttpStatus.badRequest,
        'user_id or password does not meet requirements',
      );
    } on HashingOverloadException {
      _logger.warning('Registration rejected: password hashing overloaded');
      return _jsonError(
        HttpStatus.serviceUnavailable,
        'Service temporarily unavailable',
      );
    } catch (e, s) {
      _logger.severe('Registration failed: Internal error', e, s);
      return _jsonError(
        HttpStatus.internalServerError,
        'Internal server error',
      );
    }
  }

  /// Handles updating the password.
  ///
  /// Requires `POST` with an authenticated [User] in context and an
  /// `application/json` body containing `old_password` and `new_password`.
  Future<Response> updatePassword(RequestContext context) async {
    if (context.request.method != HttpMethod.post) return _methodNotAllowed();

    try {
      final User user;
      try {
        user = context.read<User>();
      } on StateError {
        _logger.info('Update password failed: User not found in context');
        return _unauthorizedJson('Unauthorized');
      }

      final body = await _readBoundedJson(context.request, 'updatePassword');
      if (body case {
        'old_password': String oldPassword,
        'new_password': String newPassword,
      }) {
        await _credentials.updatePassword(user.id, oldPassword, newPassword);
        try {
          await _tokens.invalidateAllRefreshTokens(user.id);
        } catch (_) {
          // Ensure the caller's active serial fails closed in memory even if
          // persistent token revocation encounters a transient storage error.
          if (user.metadata['serial'] case String serial) {
            _tokens.markSerialRevoked(serial);
          }
          rethrow;
        }
        return Response(
          statusCode: HttpStatus.noContent,
          headers: _securityHeaders,
        );
      }

      _logger.info('Update password failed: Missing fields');
      return _jsonError(
        HttpStatus.badRequest,
        'Missing old_password or new_password',
      );
    } on _HttpAbort catch (e) {
      return e.response;
    } on UserDoesNotExistException {
      _logger.info('Update password failed: Invalid credentials');
      return _unauthorizedJson('Invalid credentials');
    } on InvalidCredentialsException {
      _logger.info('Update password failed: Invalid credentials');
      return _unauthorizedJson('Invalid credentials');
    } on HashingOverloadException {
      _logger.warning('Update password rejected: password hashing overloaded');
      return _jsonError(
        HttpStatus.serviceUnavailable,
        'Service temporarily unavailable',
      );
    } catch (e, s) {
      _logger.severe('Update password failed: Internal error', e, s);
      return _jsonError(
        HttpStatus.internalServerError,
        'Internal server error',
      );
    }
  }

  /// Generates a temporary token that can be used to authenticate requests.
  ///
  /// Requires `POST` with a case-insensitive `Authorization: Bearer <token>`
  /// header.
  Future<Response> generateTempToken(RequestContext context) async {
    if (context.request.method != HttpMethod.post) return _methodNotAllowed();

    try {
      // The user object might not contain the raw access token needed for generation.
      // However, AuthTokensManager.generateTempToken takes an accessToken.
      // AuthFrog.authenticator validates the token but doesn't pass it through in the User object.
      // We need to extract the token from the context/request again or store it in User metadata.
      final token = _extractBearerToken(
        _header(context.request.headers, 'authorization'),
      );
      if (token == null) {
        return _jsonError(HttpStatus.badRequest, 'Missing bearer token');
      }

      final jwt = await _tokens.generateTempToken(token);
      return Response(
        body: jwt,
        headers: {'Content-Type': 'application/jwt', ..._securityHeaders},
      );
    } on AccessTokenInvalid {
      _logger.warning('Failed to generate temp token: invalid access token');
      return _unauthorizedJson('Invalid access token');
    } on ArgumentError {
      _logger.warning('Failed to generate temp token: invalid parameters');
      return _jsonError(HttpStatus.badRequest, 'Invalid request parameters');
    } on StateError {
      _logger.warning(
        'Failed to generate temp token: active token cap reached',
      );
      return _jsonError(
        HttpStatus.tooManyRequests,
        'Too many active temporary tokens',
      );
    } catch (e, s) {
      _logger.severe('Failed to generate temp token', e, s);
      return _jsonError(
        HttpStatus.internalServerError,
        'Internal server error',
      );
    }
  }

  /// Handles token refreshing.
  ///
  /// Requires `POST` with an `application/json` body containing
  /// `refresh_token`.
  Future<Response> refresh(RequestContext context) async {
    if (context.request.method != HttpMethod.post) return _methodNotAllowed();

    try {
      final body = await _readBoundedJson(context.request, 'refresh');
      if (body case {'refresh_token': String refreshToken}) {
        // 1. Validate the refresh token and get its payload
        final payload = await _tokens.getPayload(
          refreshToken,
          isRefreshToken: true,
        );
        final sub = payload.jsonContent['sub'];
        if (sub is! String) {
          return _unauthorizedJson('Invalid refresh token');
        }

        // 2. Verify user still exists
        try {
          await _credentials.storage.getPasswordHash(sub);
        } on UserDoesNotExistException {
          _logger.info('Refresh failed: User does not exist');
          return _unauthorizedJson('Invalid refresh token');
        }

        // 3. Fetch fresh roles
        final roles = await _getUserRoles(sub);

        // 4. Exchange for new tokens
        final tokens = await _tokens.newAccessToken(
          refreshToken,
          extraClaims: {'roles': roles},
        );

        return Response(
          statusCode: HttpStatus.ok,
          body: jsonEncode(tokens),
          headers: _jsonSecurityHeaders,
        );
      }

      _logger.info('Refresh failed: Missing refresh_token');
      return _jsonError(HttpStatus.badRequest, 'Missing refresh_token');
    } on _HttpAbort catch (e) {
      return e.response;
    } on RefreshTokenInvalid catch (e) {
      _logger.info('Refresh failed: Invalid refresh token (${e.reason})');
      return _unauthorizedJson('Invalid refresh token');
    } catch (e, s) {
      _logger.severe('Refresh failed: Internal error', e, s);
      return _jsonError(
        HttpStatus.internalServerError,
        'Internal server error',
      );
    }
  }

  /// Handles user logout.
  ///
  /// Requires `POST`. Supports both:
  /// 1. Unauthenticated JSON body `{"refresh_token": "<jwe>"}` with
  ///    `Content-Type: application/json` (matching `AuthShelf.logout` and
  ///    `AuthClient.logout()`).
  /// 2. Authenticated fallback when no body or `Content-Type` header is
  ///    provided, invalidating the refresh token serial from `context.read<User>()`.
  Future<Response> logout(RequestContext context) async {
    if (context.request.method != HttpMethod.post) return _methodNotAllowed();

    try {
      final headers = context.request.headers;
      final rawLength = _header(headers, 'content-length')?.trim();
      final hasBody =
          _header(headers, 'content-type') != null ||
          (rawLength != null && rawLength.isNotEmpty && rawLength != '0');

      if (hasBody) {
        if (await _readBoundedJson(context.request, 'logout') case {
          'refresh_token': String refreshToken,
        }) {
          final payload = await _tokens.getPayload(
            refreshToken,
            isRefreshToken: true,
          );
          if (payload.jsonContent case {
            'serial': String serial,
            'counter': num counter,
            'sub': String sub,
          }) {
            await _tokens.invalidateRefreshToken(serial, sub, counter);
            return Response(
              statusCode: HttpStatus.noContent,
              headers: _securityHeaders,
            );
          }
          return _unauthorizedJson('Invalid refresh token');
        }
        return _jsonError(HttpStatus.badRequest, 'Missing refresh_token');
      }

      if ((await _readBoundedBytes(context.request, 'logout')).isNotEmpty) {
        return _jsonError(
          HttpStatus.unsupportedMediaType,
          'Unsupported Media Type',
        );
      }

      final user = context.read<User>();
      if (user.metadata['serial'] case String serial when serial.isNotEmpty) {
        await _tokens.invalidateRefreshToken(serial, user.id, 0);
        return Response(
          statusCode: HttpStatus.noContent,
          headers: _securityHeaders,
        );
      }
      return _unauthorizedJson('Unauthorized');
    } on _HttpAbort catch (e) {
      return e.response;
    } on RefreshTokenInvalid catch (e) {
      _logger.info('Logout failed: Invalid refresh token (${e.reason})');
      return _unauthorizedJson('Invalid refresh token');
    } on StateError {
      _logger.warning('Logout failed: User not found in context');
      return _unauthorizedJson('Unauthorized');
    } catch (e, s) {
      _logger.warning('Logout failed', e, s);
      return _unauthorizedJson('Unauthorized');
    }
  }

  User? _userFromClaims(dynamic content) {
    if (content is! Map<String, dynamic>) return null;
    final id = content['sub'];
    if (id is! String) return null;

    final roles = <UserRole>[];
    if (content['roles'] case List rolesRaw) {
      for (final item in rolesRaw) {
        if (item case {'role': String role, 'scope': String? scope}) {
          roles.add(UserRole(role: role, scope: scope));
        }
      }
    }

    final metadata = <String, dynamic>{
      'iat': content['iat'],
      'exp': content['exp'],
      'serial': content['serial'],
    };

    return User(id: id, roles: roles, metadata: metadata);
  }

  Future<Object?> _readBoundedJson(Request request, String endpoint) async {
    final headers = request.headers;
    if (!_isJsonContentType(_header(headers, 'content-type'))) {
      _logger.info('$endpoint rejected: unsupported Content-Type');
      throw _HttpAbort(
        _jsonError(HttpStatus.unsupportedMediaType, 'Unsupported Media Type'),
      );
    }

    final rawLength = _header(headers, 'content-length');
    if (rawLength != null && rawLength.isNotEmpty) {
      final declared = int.tryParse(rawLength.trim());
      if (declared == null || declared < 0) {
        _logger.info('$endpoint rejected: invalid Content-Length ($rawLength)');
        throw _HttpAbort(
          _jsonError(HttpStatus.badRequest, 'Invalid payload size'),
        );
      }
      if (declared > _maxAuthContentLength) {
        _logger.info(
          '$endpoint rejected: declared payload too large ($declared)',
        );
        throw _HttpAbort(
          _jsonError(HttpStatus.requestEntityTooLarge, 'Payload too large'),
        );
      }
    }

    final bytes = await _readBoundedBytes(request, endpoint);
    if (bytes.isEmpty) {
      throw _HttpAbort(_jsonError(HttpStatus.badRequest, 'Invalid JSON'));
    }

    final String bodyText;
    try {
      bodyText = utf8.decode(bytes);
    } on FormatException catch (e) {
      // Log only e.message; never log raw body bytes or FormatException.source.
      _logger.info('$endpoint failed: Invalid UTF-8 (${e.message})');
      throw _HttpAbort(_jsonError(HttpStatus.badRequest, 'Invalid JSON'));
    }

    try {
      return jsonDecode(bodyText);
    } on FormatException catch (e) {
      // Log only e.message; never pass FormatException as Logger error object.
      _logger.info('$endpoint failed: Invalid JSON (${e.message})');
      throw _HttpAbort(_jsonError(HttpStatus.badRequest, 'Invalid JSON'));
    }
  }

  Future<Uint8List> _readBoundedBytes(Request request, String endpoint) async {
    final builder = BytesBuilder(copy: false);
    var total = 0;
    await for (final chunk in request.bytes()) {
      total += chunk.length;
      if (total > _maxAuthContentLength) {
        _logger.info('$endpoint rejected: streamed payload exceeded limit');
        throw _HttpAbort(
          _jsonError(HttpStatus.requestEntityTooLarge, 'Payload too large'),
        );
      }
      builder.add(chunk);
    }
    return builder.takeBytes();
  }

  static String? _header(Map<String, String> headers, String lowerName) {
    final direct = headers[lowerName];
    if (direct != null) return direct;
    for (final entry in headers.entries) {
      if (entry.key.toLowerCase() == lowerName) return entry.value;
    }
    return null;
  }

  static bool _isJsonContentType(String? contentType) {
    if (contentType == null) return false;
    final mediaType = contentType.split(';').first.trim().toLowerCase();
    return mediaType == 'application/json';
  }

  static String? _extractBearerToken(String? header) {
    if (header == null) return null;
    final trimmed = header.trim();
    if (trimmed.length < 7) return null;
    if (trimmed.substring(0, 7).toLowerCase() != 'bearer ') return null;
    final token = trimmed.substring(7).trim();
    return token.isEmpty ? null : token;
  }

  static Response _methodNotAllowed() {
    return Response(
      statusCode: HttpStatus.methodNotAllowed,
      body: jsonEncode({'error': 'Method not allowed'}),
      headers: {'allow': 'POST', ..._jsonSecurityHeaders},
    );
  }

  static Response _jsonError(int statusCode, String message) {
    return Response(
      statusCode: statusCode,
      body: jsonEncode({'error': message}),
      headers: _jsonSecurityHeaders,
    );
  }

  static Response _unauthorizedJson(String message) {
    return Response(
      statusCode: HttpStatus.unauthorized,
      body: jsonEncode({'error': message}),
      headers: _unauthorizedHeaders,
    );
  }
}
