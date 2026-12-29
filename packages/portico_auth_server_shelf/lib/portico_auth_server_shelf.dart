/// An example implementation of using [AuthTokensManager] with Shelf handlers.
library;

import 'dart:convert';
import 'dart:io' show HttpStatus;
import 'dart:typed_data';

import 'package:logging/logging.dart';
import 'package:portico_auth_credentials/portico_auth_credentials.dart';
import 'package:portico_auth_roles/portico_auth_roles.dart';
import 'package:portico_auth_tokens/portico_auth_tokens.dart'
    show
        AccessTokenInvalid,
        AuthTokensManager,
        RefreshTokenInvalid,
        TokenRecord,
        TokenSet;
import 'package:shelf/shelf.dart';

import 'src/exceptions.dart';
export 'src/exceptions.dart';

const _securityHeaders = <String, String>{
  'cache-control': 'no-store',
  'pragma': 'no-cache',
  'x-content-type-options': 'nosniff',
};

const _jsonSecurityHeaders = <String, String>{
  'content-type': 'application/json; charset=utf-8',
  ..._securityHeaders,
};

const _unauthorizedHeaders = <String, String>{
  ..._jsonSecurityHeaders,
  'www-authenticate': 'Bearer',
};

final class _HttpAbort implements Exception {
  final Response response;
  const _HttpAbort(this.response);
}

/// Shelf based Portico Authentication handlers.
class AuthShelf {
  /// Logger for this server.
  static final log = Logger('auth.shelf');

  /// The token manager for minting and validating JWTs.
  final AuthTokensManager tokens;

  /// The credentials manager for user registration and verification.
  final AuthCredentialsManager credentials;

  /// The role manager for managing user roles.
  final AuthRoleManager roles;

  /// The maximum content-length for any auth body.
  final int _maxAuthContentLength;

  /// Creates a new [AuthShelf].
  AuthShelf(
    this.tokens, {
    required this.credentials,
    required this.roles,
    int maxAuthContentLength = 10240,
  }) : _maxAuthContentLength = maxAuthContentLength;

  /// Deletes a user account and revokes all associated sessions and roles.
  ///
  /// Executes in strict fail-closed order:
  /// 1. Invalidates all refresh tokens for [userId].
  /// 2. Unassigns all roles for [userId].
  /// 3. Deletes credential records for [userId].
  Future<void> deleteUser(String userId) async {
    await tokens.invalidateAllRefreshTokens(userId);
    await roles.unassignAllRolesForUser(userId);
    await credentials.deleteUser(userId);
  }

  /// Handles user registration requests.
  ///
  /// Expects an `application/json` body with `user_id` and `password`.
  Future<Response> register(Request request) async {
    try {
      final data = await _readBoundedJson(request, 'register');
      if (data case {'user_id': String userId, 'password': String password}) {
        await credentials.registerUser(userId, password);
        return Response(HttpStatus.created, headers: _securityHeaders);
      }
      return _jsonError(HttpStatus.badRequest, 'Missing user_id or password');
    } on _HttpAbort catch (e) {
      return e.response;
    } on UserAlreadyExistsException {
      log.warning('Registration failed: user already exists');
      return _jsonError(HttpStatus.conflict, 'User already exists');
    } on InvalidCredentialsException {
      log.warning('Registration failed: credentials rejected');
      return _jsonError(
        HttpStatus.forbidden,
        'user_id or password does not meet requirements',
      );
    } on HashingOverloadException {
      log.warning('Registration rejected: password hashing overloaded');
      return _jsonError(
        HttpStatus.serviceUnavailable,
        'Service temporarily unavailable',
      );
    } catch (e, s) {
      log.severe('Unexpected error during registration', e, s);
      return _jsonError(
        HttpStatus.internalServerError,
        'Internal server error',
      );
    }
  }

  /// Handles updating the password.
  ///
  /// Expects an `application/json` body with `old_password` and `new_password`
  /// on a request authenticated by [middleware].
  Future<Response> updatePassword(Request request) async {
    try {
      final token = request.context['portico-token'];
      if (token is! TokenRecord) {
        return _unauthorizedJson('Unauthorized');
      }

      final data = await _readBoundedJson(request, 'updatePassword');
      if (data case {
        'old_password': String oldPassword,
        'new_password': String newPassword,
      }) {
        await credentials.updatePassword(
          token.userId,
          oldPassword,
          newPassword,
        );
        try {
          await tokens.invalidateAllRefreshTokens(token.userId);
        } catch (_) {
          // Ensure the caller's active serial fails closed in memory even if
          // persistent token revocation encounters a transient storage error.
          tokens.markSerialRevoked(token.serial);
          rethrow;
        }
        return Response(HttpStatus.noContent, headers: _securityHeaders);
      }
      return _jsonError(
        HttpStatus.badRequest,
        'Missing old_password or new_password',
      );
    } on _HttpAbort catch (e) {
      return e.response;
    } on UserDoesNotExistException {
      log.warning('Update password failed: user not found');
      return _unauthorizedJson('Invalid credentials');
    } on InvalidCredentialsException {
      log.warning('Update password failed: invalid credentials');
      return _unauthorizedJson('Invalid credentials');
    } on HashingOverloadException {
      log.warning('Update password rejected: password hashing overloaded');
      return _jsonError(
        HttpStatus.serviceUnavailable,
        'Service temporarily unavailable',
      );
    } catch (e, s) {
      log.severe('Unexpected error during update password', e, s);
      return _jsonError(
        HttpStatus.internalServerError,
        'Internal server error',
      );
    }
  }

  /// Handles user login requests.
  ///
  /// Expects an `application/json` body with `user_id` and `password`.
  /// Returns a [TokenSet] as JSON on success.
  Future<Response> login(Request request) async {
    try {
      final data = await _readBoundedJson(request, 'login');
      if (data case {'user_id': String userId, 'password': String password}) {
        await credentials.verifyCredentials(userId, password);

        // Fetch roles
        final roles = await _getUserRoles(userId);

        final tokens = await this.tokens.mintTokens(
          userId,
          extraClaims: {'roles': roles},
        );
        return Response.ok(jsonEncode(tokens), headers: _jsonSecurityHeaders);
      }
      return _jsonError(HttpStatus.badRequest, 'Missing user_id or password');
    } on _HttpAbort catch (e) {
      return e.response;
    } on UserDoesNotExistException {
      log.warning('Login failed: invalid credentials');
      return _unauthorizedJson('Invalid user_id or password');
    } on InvalidCredentialsException {
      log.warning('Login failed: invalid credentials');
      return _unauthorizedJson('Invalid user_id or password');
    } on HashingOverloadException {
      log.warning('Login rejected: password hashing overloaded');
      return _jsonError(
        HttpStatus.serviceUnavailable,
        'Service temporarily unavailable',
      );
    } catch (e, s) {
      log.severe('Unexpected error during login', e, s);
      return _jsonError(
        HttpStatus.internalServerError,
        'Internal server error',
      );
    }
  }

  /// Shelf middleware for checking user tokens.
  ///
  /// Extracts the Bearer token from the `Authorization` header (case-insensitive
  /// scheme), validates it as a standard access token (`at+jwt`), and attaches
  /// the payload to the request context. Query-string tokens are not accepted.
  Handler middleware(Handler innerHandler) {
    return (Request request) async {
      final auth = _extractBearerToken(request.headers['authorization']);
      if (auth == null) {
        return _unauthorizedJson('Unauthorized');
      }
      try {
        final token = await tokens.validateToken(auth);
        final payload = token.claims;

        request = request.change(
          context: {'jwt': payload, 'portico-token': token, 'auth': auth},
        );
        log.info(
          'user [${payload['sub']}] authorized for [${request.url.path}]',
        );
        // now, we could validate that the user is in our database;
        // or we could also track the serial number this AT was generated with
        // and see if it exists in the database; but we'd be doing that for
        // every API call.
      } catch (e) {
        log.warning('error while checking authorization (${e.runtimeType})');
        return _unauthorizedJson('Unauthorized');
      }
      return innerHandler(request);
    };
  }

  /// Opt-in Shelf middleware for endpoints authenticated by a single-use
  /// temporary token (`temp+jwt`).
  ///
  /// Rejects standard access tokens and refresh tokens.
  Handler tempTokenMiddleware(Handler innerHandler) {
    return (Request request) async {
      final auth = _extractBearerToken(request.headers['authorization']);
      if (auth == null) {
        return _unauthorizedJson('Unauthorized');
      }
      try {
        final token = await tokens.validateTempToken(auth);
        final payload = token.claims;

        request = request.change(
          context: {'jwt': payload, 'portico-token': token, 'auth': auth},
        );
        log.info(
          'user [${payload['sub']}] authorized with temp token for '
          '[${request.url.path}]',
        );
      } catch (e) {
        log.warning('error while checking temp token (${e.runtimeType})');
        return _unauthorizedJson('Unauthorized');
      }
      return innerHandler(request);
    };
  }

  /// Generates a temporary token that can be used to authenticate requests.
  Future<Response> generateTempToken(Request request) async {
    if (request.context case {'auth': String auth}) {
      try {
        final jwt = await tokens.generateTempToken(auth);
        return Response.ok(
          jwt,
          headers: {'content-type': 'application/jwt', ..._securityHeaders},
        );
      } on AccessTokenInvalid {
        log.warning('Failed to generate temp token: invalid access token');
        return _unauthorizedJson('Invalid access token');
      } on ArgumentError {
        log.warning('Failed to generate temp token: invalid parameters');
        return _jsonError(HttpStatus.badRequest, 'Invalid request parameters');
      } on StateError {
        log.warning('Failed to generate temp token: active token cap reached');
        return _jsonError(
          HttpStatus.tooManyRequests,
          'Too many active temporary tokens',
        );
      } catch (e, s) {
        log.severe('Unexpected error during temp token generation', e, s);
        return _jsonError(
          HttpStatus.internalServerError,
          'Internal server error',
        );
      }
    }
    return _jsonError(HttpStatus.badRequest, 'Bad Request');
  }

  /// Handle exchanging a refresh token for an access token.
  ///
  /// Since this can be called after the access token has expired, it should be
  /// from a unauthed router call.
  ///
  /// A new refresh token will be returned to the user.
  Future<Response> refresh(Request request) async {
    try {
      final data = await _readBoundedJson(request, 'refresh');
      if (data case {'refresh_token': String refreshToken}) {
        // 1. Validate the refresh token and get its payload
        final payload = await this.tokens.getPayload(
          refreshToken,
          isRefreshToken: true,
        );
        final sub = payload.jsonContent['sub'];
        if (sub is! String) {
          return _unauthorizedJson('Invalid refresh token');
        }

        // 2. Verify user still exists
        try {
          await credentials.storage.getPasswordHash(sub);
        } on UserDoesNotExistException {
          log.warning('Token refresh failed: user no longer exists');
          return _unauthorizedJson('Invalid refresh token');
        }

        // 3. Fetch fresh roles
        final roles = await _getUserRoles(sub);

        // 4. Exchange for new tokens
        final tokens = await this.tokens.newAccessToken(
          refreshToken,
          extraClaims: {'roles': roles},
        );
        return Response.ok(json.encode(tokens), headers: _jsonSecurityHeaders);
      }
      return _jsonError(HttpStatus.badRequest, 'Bad Request');
    } on _HttpAbort catch (e) {
      return e.response;
    } on RefreshTokenInvalid catch (e) {
      log.warning('error handling access token refresh: ${e.reason}');
      return _unauthorizedJson('Invalid refresh token');
    } catch (e, s) {
      log.severe('Unexpected error during access token refresh', e, s);
      return _jsonError(
        HttpStatus.internalServerError,
        'Internal server error',
      );
    }
  }

  /// Invalidate a refresh token, for example when the user logs out of the service.
  Future<Response> logout(Request request) async {
    try {
      final data = await _readBoundedJson(request, 'logout');
      if (data case {'refresh_token': String refreshToken}) {
        final payload = await tokens.getPayload(
          refreshToken,
          isRefreshToken: true,
        );
        if (payload.jsonContent case {
          'serial': String serial,
          'counter': num counter,
          'sub': String sub,
        }) {
          await tokens.invalidateRefreshToken(serial, sub, counter);
          return Response.ok(null, headers: _securityHeaders);
        }
      }
      return _jsonError(HttpStatus.badRequest, 'Bad Request');
    } on _HttpAbort catch (e) {
      return e.response;
    } on RefreshTokenInvalid catch (e) {
      log.warning('error handling refresh token invalidation: ${e.reason}');
      return _unauthorizedJson('Invalid refresh token');
    } catch (e, s) {
      log.severe('Unexpected error during refresh token invalidation', e, s);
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
    final assignments = await this.roles.getUserAssignments(userId);
    final roles = {
      for (final r in await this.roles.listRoles(
        includeInactive: includeInactive,
      ))
        r.name,
    };
    return [
      for (final a in assignments)
        if (roles.contains(a.roleName)) {'role': a.roleName, 'scope': a.scope},
    ];
  }

  /// Middleware to catch exceptions and return 401/403/500.
  ///
  /// Rethrows [HijackException] so WebSocket and SSE upgrades continue to work.
  Handler exceptionRequestHandler(Handler innerHandler) {
    return (Request request) async {
      try {
        return await innerHandler(request);
      } on HijackException {
        rethrow;
      } on ForbiddenException catch (e) {
        log.warning('Access denied: ${e.message}');
        return _jsonError(HttpStatus.forbidden, 'Forbidden');
      } on UnauthorizedException catch (e) {
        log.warning('Access denied: ${e.message}');
        return _unauthorizedJson('Unauthorized');
      } catch (e, s) {
        log.warning('Internal error: $e\n$s');
        return _jsonError(
          HttpStatus.internalServerError,
          'Internal server error',
        );
      }
    };
  }

  /// Helper to enforce role requirements within a handler.
  ///
  /// Throws [ForbiddenException]/[UnauthorizedException] if the requirement
  /// is not met. Ensure [exceptionRequestHandler] is used in the pipeline to
  /// catch this.
  void requiredRole(Request request, String role, {String? scope}) {
    final context = request.context;
    if (!context.containsKey('jwt')) {
      throw UnauthorizedException('Unauthenticated request');
    }

    if (context['jwt'] case Map<String, dynamic> payload) {
      final roles = payload['roles'];
      if (roles is List) {
        for (final assignment in roles) {
          if (assignment case {'role': String r, 'scope': String? s}) {
            if (r == role && s == scope) {
              return; // Authorized
            }
          }
        }
      }
    }
    throw ForbiddenException('Insufficient permissions');
  }

  Future<Object?> _readBoundedJson(Request request, String endpoint) async {
    if (!_isJsonContentType(request.headers['content-type'])) {
      log.warning('$endpoint rejected: unsupported Content-Type');
      throw _HttpAbort(
        _jsonError(HttpStatus.unsupportedMediaType, 'Unsupported Media Type'),
      );
    }

    final rawLength = request.headers['content-length'];
    if (rawLength != null && rawLength.isNotEmpty) {
      final declared = int.tryParse(rawLength.trim());
      if (declared == null || declared < 0) {
        log.warning('$endpoint rejected: invalid Content-Length ($rawLength)');
        throw _HttpAbort(
          _jsonError(HttpStatus.badRequest, 'Invalid payload size'),
        );
      }
      if (declared > _maxAuthContentLength) {
        log.warning(
          '$endpoint rejected: declared payload too large ($declared)',
        );
        throw _HttpAbort(
          _jsonError(HttpStatus.requestEntityTooLarge, 'Payload too large'),
        );
      }
    }

    final builder = BytesBuilder(copy: false);
    var total = 0;
    await for (final chunk in request.read()) {
      total += chunk.length;
      if (total > _maxAuthContentLength) {
        log.warning('$endpoint rejected: streamed payload exceeded limit');
        throw _HttpAbort(
          _jsonError(HttpStatus.requestEntityTooLarge, 'Payload too large'),
        );
      }
      builder.add(chunk);
    }

    final bytes = builder.takeBytes();
    if (bytes.isEmpty) {
      throw _HttpAbort(_jsonError(HttpStatus.badRequest, 'Invalid JSON'));
    }

    final String bodyText;
    try {
      bodyText = utf8.decode(bytes);
    } on FormatException catch (e) {
      // Log only e.message; never log raw body bytes or FormatException.source.
      log.warning('Invalid UTF-8 in $endpoint request: ${e.message}');
      throw _HttpAbort(_jsonError(HttpStatus.badRequest, 'Invalid JSON'));
    }

    try {
      return jsonDecode(bodyText);
    } on FormatException catch (e) {
      // Log only e.message; never interpolate $e or pass e as error object.
      log.warning('Invalid JSON in $endpoint request: ${e.message}');
      throw _HttpAbort(_jsonError(HttpStatus.badRequest, 'Invalid JSON'));
    }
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

  static Response _jsonError(int statusCode, String message) {
    return Response(
      statusCode,
      body: jsonEncode({'error': message}),
      headers: _jsonSecurityHeaders,
    );
  }

  static Response _unauthorizedJson(String message) {
    return Response(
      HttpStatus.unauthorized,
      body: jsonEncode({'error': message}),
      headers: _unauthorizedHeaders,
    );
  }
}
