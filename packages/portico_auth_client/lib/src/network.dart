import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import 'exceptions.dart';

/// A network client specifically for interacting with the authentication server.
class AuthNetworkClient {
  final http.Client _client;
  final Uri loginUrl;
  final Uri registerUrl;
  final Uri refreshUrl;
  final Uri logoutUrl;
  final Uri updatePasswordUrl;
  final bool needsClosing;

  /// Timeout applied to each outgoing authentication HTTP request.
  final Duration requestTimeout;

  AuthNetworkClient(
    this._client, {
    required this.loginUrl,
    required this.registerUrl,
    required this.refreshUrl,
    required this.logoutUrl,
    required this.updatePasswordUrl,
    this.needsClosing = false,
    bool allowInsecureHttp = false,
    this.requestTimeout = const Duration(seconds: 15),
  }) {
    validateEndpointUri(
      loginUrl,
      'loginUrl',
      allowInsecureHttp: allowInsecureHttp,
    );
    validateEndpointUri(
      registerUrl,
      'registerUrl',
      allowInsecureHttp: allowInsecureHttp,
    );
    validateEndpointUri(
      refreshUrl,
      'refreshUrl',
      allowInsecureHttp: allowInsecureHttp,
    );
    validateEndpointUri(
      logoutUrl,
      'logoutUrl',
      allowInsecureHttp: allowInsecureHttp,
    );
    validateEndpointUri(
      updatePasswordUrl,
      'updatePasswordUrl',
      allowInsecureHttp: allowInsecureHttp,
    );
    if (requestTimeout <= Duration.zero) {
      throw ArgumentError.value(
        requestTimeout,
        'requestTimeout',
        'must be positive',
      );
    }
  }

  /// Validates that [uri] uses `https` (or `http` when [allowInsecureHttp] is
  /// explicitly `true`).
  static void validateEndpointUri(
    Uri uri,
    String name, {
    required bool allowInsecureHttp,
  }) {
    final scheme = uri.scheme.toLowerCase();
    if (scheme == 'https') return;
    if (allowInsecureHttp && scheme == 'http') return;
    throw ArgumentError.value(
      uri,
      name,
      allowInsecureHttp
          ? 'Endpoint URI must use https or http scheme'
          : 'Endpoint URI must use https scheme '
                '(pass allowInsecureHttp: true for local development)',
    );
  }

  void close() {
    if (needsClosing) _client.close();
  }

  /// Sends an update password request.
  Future<void> updatePassword(
    String oldPassword,
    String newPassword, {
    required Map<String, String> headers,
  }) async {
    await _post(updatePasswordUrl, {
      'old_password': oldPassword,
      'new_password': newPassword,
    }, headers: headers);
  }

  /// Sends a login request.
  Future<Map<String, dynamic>> login(String userId, String password) async {
    return _post(loginUrl, {'user_id': userId, 'password': password});
  }

  /// Sends a registration request.
  Future<void> register(String userId, String password) async {
    await _post(registerUrl, {'user_id': userId, 'password': password});
  }

  /// Sends a refresh token request.
  Future<Map<String, dynamic>> refresh(String refreshToken) async {
    return _post(refreshUrl, {'refresh_token': refreshToken});
  }

  /// Invalidates the [refreshToken].
  Future<void> logout(String refreshToken) async {
    try {
      await _post(logoutUrl, {'refresh_token': refreshToken});
    } catch (_) {
      // Best effort invalidation
    }
  }

  Future<Map<String, dynamic>> _post(
    Uri url,
    Map<String, dynamic> body, {
    Map<String, String>? headers,
  }) async {
    final request = http.Request('POST', url)
      ..followRedirects = false
      ..headers.addAll({...?headers, 'content-type': 'application/json'})
      ..bodyBytes = utf8.encode(jsonEncode(body));

    final http.Response response;
    try {
      response = await (() async {
        final streamed = await _client.send(request);
        return http.Response.fromStream(streamed);
      })().timeout(requestTimeout);
    } on TimeoutException {
      throw const AuthNetworkException('Authentication request timed out.');
    }

    if (response.statusCode >= 200 && response.statusCode < 300) {
      if (response.body.isEmpty) return {};
      final decoded = _tryDecode(response.body);
      if (decoded == null) {
        throw AuthServerException(
          'Invalid JSON response from server',
          statusCode: response.statusCode,
        );
      }
      return decoded;
    }

    if (response.statusCode >= 300 && response.statusCode < 400) {
      throw AuthServerException(
        'Unexpected redirect response (${response.statusCode})',
        statusCode: response.statusCode,
      );
    }

    _handleError(response);
  }

  Never _handleError(http.Response response) {
    final body = _tryDecode(response.body);
    final rawMessage = body?['error'] ?? body?['message'];
    final reason = response.reasonPhrase;
    final message = rawMessage is String && rawMessage.isNotEmpty
        ? rawMessage
        : (reason != null && reason.isNotEmpty
              ? reason
              : 'HTTP ${response.statusCode}');

    switch (response.statusCode) {
      case 401:
        throw const AuthInvalidCredentialsException();
      case 409:
        throw const AuthUserAlreadyExistsException();
      case 400:
        throw AuthServerException(message, statusCode: 400);
      default:
        throw AuthServerException(
          'Unexpected server error: $message',
          statusCode: response.statusCode,
        );
    }
  }

  Map<String, dynamic>? _tryDecode(String body) {
    try {
      final decoded = jsonDecode(body);
      return decoded is Map<String, dynamic> ? decoded : null;
    } catch (_) {
      return null;
    }
  }
}
