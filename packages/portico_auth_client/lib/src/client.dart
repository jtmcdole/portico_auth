import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:clock/clock.dart';
import 'package:http/http.dart' as http;
import 'package:meta/meta.dart';
import 'package:portico_auth_tokens/portico_auth_tokens.dart';

import 'exceptions.dart';
import 'in_memory_token_storage.dart';
import 'models.dart';
import 'network.dart';
import 'token_storage.dart';

void _emptyCallback(AuthState _) {}

/// The client-side SDK for the Dart Auth Service.
class AuthClient {
  final TokenStorage _storage;
  final AuthNetworkClient _network;
  final Clock _clock;
  final Random _random;

  int _sessionEpoch = 0;
  bool _closed = false;
  bool _initCompleted = false;

  var _refreshCompleter = Completer<void>.sync()..complete();
  TokenSet? _cachedTokens;
  DateTime? _refreshDeadline;
  late final Future<TokenSet?> _initFuture;

  /// Creates a new [AuthClient].
  ///
  /// [storage] is the storage adapter for persisting tokens. Defaults to [InMemoryTokenStorage].
  /// [client] is the [http.Client] to use for network requests.
  ///
  /// All endpoint URIs must use `https` unless [allowInsecureHttp] is
  /// explicitly set to `true` (for local development only).
  /// [requestTimeout] bounds each outgoing auth HTTP request.
  AuthClient({
    required Uri loginUrl,
    required Uri registerUrl,
    required Uri refreshUrl,
    required Uri logoutUrl,
    required Uri updatePasswordUrl,
    TokenStorage? storage,
    http.Client? client,
    bool allowInsecureHttp = false,
    Duration requestTimeout = const Duration(seconds: 15),
    this.onAuthStateChanged = _emptyCallback,
    @visibleForTesting AuthNetworkClient? networkClient,
    @visibleForTesting Clock clock = const Clock(),
    @visibleForTesting Random? random,
  }) : _storage = storage ?? InMemoryTokenStorage(),
       _network =
           networkClient ??
           AuthNetworkClient(
             client ?? http.Client(),
             loginUrl: loginUrl,
             registerUrl: registerUrl,
             refreshUrl: refreshUrl,
             logoutUrl: logoutUrl,
             updatePasswordUrl: updatePasswordUrl,
             needsClosing: client == null,
             allowInsecureHttp: allowInsecureHttp,
             requestTimeout: requestTimeout,
           ),
       _clock = clock,
       _random = random ?? Random() {
    AuthNetworkClient.validateEndpointUri(
      loginUrl,
      'loginUrl',
      allowInsecureHttp: allowInsecureHttp,
    );
    AuthNetworkClient.validateEndpointUri(
      registerUrl,
      'registerUrl',
      allowInsecureHttp: allowInsecureHttp,
    );
    AuthNetworkClient.validateEndpointUri(
      refreshUrl,
      'refreshUrl',
      allowInsecureHttp: allowInsecureHttp,
    );
    AuthNetworkClient.validateEndpointUri(
      logoutUrl,
      'logoutUrl',
      allowInsecureHttp: allowInsecureHttp,
    );
    AuthNetworkClient.validateEndpointUri(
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
    _updateState(const Unauthenticated());
    _initFuture = _initialize();
  }

  /// The current state value.
  AuthState get state => _state;
  AuthState _state = const Unauthenticated();

  /// A future that completes when the client has finished initializing.
  @visibleForTesting
  Future<void> get ready => _initFuture;

  /// The current authentication state.
  Function(AuthState) onAuthStateChanged;

  /// Logs in with [userId] and [password].
  Future<void> login(String userId, String password) async {
    if (_closed) {
      throw StateError('AuthClient has been closed');
    }
    final epoch = ++_sessionEpoch;
    _cachedTokens = null;
    _refreshDeadline = null;
    _cancelRefresh();

    await _initFuture;
    if (_closed || epoch != _sessionEpoch) return;

    _updateState(const Authenticating());
    try {
      final tokensMap = await _network.login(userId, password);
      if (_closed || epoch != _sessionEpoch) return;

      final tokens = TokenSet.fromJson(tokensMap);
      final user = _userFromToken(tokens.accessToken);
      await _saveTokens(tokens, expectedEpoch: epoch);
      if (_closed || epoch != _sessionEpoch) return;

      _updateState(Authenticated(user));
    } catch (e) {
      if (!_closed && epoch == _sessionEpoch) {
        _updateState(const Unauthenticated());
      }
      rethrow;
    }
  }

  /// Registers a new user with [userId] and [password].
  ///
  /// [login] should be called after registering to get new tokens.
  Future<void> register(String userId, String password) async {
    await _network.register(userId, password);
  }

  /// Updates the user's password and logs them out.
  ///
  /// This requires the server to support the update password endpoint.
  Future<void> updatePassword(String oldPassword, String newPassword) async {
    if (_closed) {
      throw const AuthNotAuthenticatedException();
    }
    if (!_initCompleted) {
      await _initFuture;
    }
    if (_closed) {
      throw const AuthNotAuthenticatedException();
    }

    // Bump epoch synchronously to discard any already in-flight refresh.
    final epoch = ++_sessionEpoch;
    _cancelRefresh();

    if (state is! Authenticated || _cachedTokens == null) {
      throw const AuthNotAuthenticatedException();
    }

    // Use the current access token directly while still unexpired to avoid
    // triggering a background grace-window refresh that could race with
    // server-side session revocation.
    final now = _clock.now().toUtc();
    if (!now.isBefore(_cachedTokens!.expirationDate.toUtc())) {
      await _performRefresh();
      if (_closed || epoch != _sessionEpoch || _cachedTokens == null) {
        throw const AuthNotAuthenticatedException();
      }
    }

    final accessToken = _cachedTokens!.accessToken;
    await _network.updatePassword(
      oldPassword,
      newPassword,
      headers: {'Authorization': 'Bearer $accessToken'},
    );

    if (epoch != _sessionEpoch) return;

    // Force local logout without server notification, as tokens are already invalidated.
    _sessionEpoch++;
    _cachedTokens = null;
    _refreshDeadline = null;
    _cancelRefresh();
    await _storage.clear();
    if (!_closed) {
      _updateState(const Unauthenticated());
    }
  }

  /// Logs out the current user.
  Future<void> logout() async {
    final awaitingInit = !_initCompleted;
    final epoch = ++_sessionEpoch;
    var tokensToInvalidate = _cachedTokens;
    _cachedTokens = null;
    _refreshDeadline = null;

    if (awaitingInit) {
      final initTokens = await _initFuture;
      tokensToInvalidate ??= initTokens;
    }

    if (epoch == _sessionEpoch) {
      await _storage.clear();
    }

    if (!_closed && epoch == _sessionEpoch) {
      _updateState(const Unauthenticated());
    }
    if (epoch == _sessionEpoch) {
      _cancelRefresh();
    }

    // Attempt to invalidate on server best-effort.
    if (tokensToInvalidate != null) {
      try {
        await _network.logout(tokensToInvalidate.refreshToken);
      } catch (_) {
        // Ignore network errors on logout.
      }
    }
  }

  /// Returns the authorization headers for making authenticated requests.
  ///
  /// Handles token refresh automatically based on expiration proximity.
  Future<Map<String, String>> httpHeaders() async {
    await _initFuture;

    if (_closed || _state is! Authenticated) {
      throw const AuthNotAuthenticatedException();
    }

    final tokens = _cachedTokens;
    final deadline = _refreshDeadline;

    if (tokens == null || deadline == null) {
      _updateState(const Unauthenticated());
      throw const AuthNotAuthenticatedException();
    }

    final now = _clock.now().toUtc();

    // Critical Point: Less than 5 minutes remaining.
    // Must wait for refresh to ensure validity.
    final criticalPoint = tokens.expirationDate.toUtc().subtract(
      const Duration(minutes: 5),
    );
    if (now.isAfter(criticalPoint)) {
      await _performRefresh();
      final refreshed = _cachedTokens;
      if (_closed || refreshed == null) {
        throw const AuthNotAuthenticatedException();
      }
      return {'Authorization': 'Bearer ${refreshed.accessToken}'};
    }

    // Grace Period: Past the randomized deadline, but safe enough (more than 5 mins left).
    // Trigger refresh in background, but return current token immediately.
    if (now.isAfter(deadline)) {
      _performRefresh().ignore();
    }

    return {'Authorization': 'Bearer ${tokens.accessToken}'};
  }

  /// Disposes resources.
  void close() {
    _closed = true;
    _sessionEpoch++;
    _cachedTokens = null;
    _refreshDeadline = null;
    _cancelRefresh();
    _network.close();
  }

  Future<TokenSet?> _initialize() async {
    final epoch = _sessionEpoch;
    final TokenSet? tokens;
    try {
      tokens = await _storage.load();
    } catch (_) {
      _initCompleted = true;
      return null;
    }
    _initCompleted = true;

    if (_closed || epoch != _sessionEpoch) {
      return tokens;
    }

    if (tokens != null) {
      // Restore state
      try {
        final user = _userFromToken(tokens.accessToken);
        _cachedTokens = tokens;
        _calculateDeadline(tokens);
        _updateState(Authenticated(user));

        // Check if we need a refresh immediately
        if (_clock.now().toUtc().isAfter(_refreshDeadline!)) {
          _performRefresh().ignore();
        }
      } catch (_) {
        if (_closed || epoch != _sessionEpoch) return tokens;
        await _storage.clear();
        if (_closed || epoch != _sessionEpoch) return tokens;
        _cachedTokens = null;
        _refreshDeadline = null;
        _updateState(const Unauthenticated());
      }
    }
    return tokens;
  }

  void _updateState(AuthState newState) {
    if (_closed) return;
    if (_state != newState) {
      _state = newState;
      onAuthStateChanged(newState);
    }
  }

  Future<void> _saveTokens(
    TokenSet tokens, {
    required int expectedEpoch,
  }) async {
    if (_closed || expectedEpoch != _sessionEpoch) return;
    await _storage.save(tokens);
    if (_closed || expectedEpoch != _sessionEpoch) {
      if (_cachedTokens == null) {
        try {
          await _storage.clear();
        } catch (_) {}
      }
      return;
    }
    _cachedTokens = tokens;
    _calculateDeadline(tokens);
  }

  void _calculateDeadline(TokenSet tokens) {
    // Random jitter between 5 and 12 minutes before expiration
    final jitterMs = _random.nextInt(7 * 60 * 1000) + 5 * 60 * 1000;
    _refreshDeadline = tokens.expirationDate.toUtc().subtract(
      Duration(milliseconds: jitterMs),
    );
  }

  void _cancelRefresh() {
    if (!_refreshCompleter.isCompleted) {
      _refreshCompleter.completeError(const AuthNotAuthenticatedException());
    }
  }

  /// The single entry point for refreshing tokens.
  /// Coalesces multiple requests into one network call.
  Future<void> _performRefresh() {
    if (_closed) {
      return Future.error(const AuthNotAuthenticatedException());
    }
    // If a refresh is already in progress, wait for it.
    if (!_refreshCompleter.isCompleted) {
      return _refreshCompleter.future;
    }

    final tokens = _cachedTokens;
    if (tokens == null) {
      return Future.error(const AuthNotAuthenticatedException());
    }

    final epoch = _sessionEpoch;
    final completer = _refreshCompleter = Completer<void>();

    // Start background refresh logic
    () async {
      try {
        final newTokensMap = await _network.refresh(tokens.refreshToken);
        if (_closed || epoch != _sessionEpoch) {
          if (!completer.isCompleted) {
            completer.completeError(const AuthNotAuthenticatedException());
          }
          return;
        }
        final newTokens = TokenSet.fromJson(newTokensMap);
        final user = _userFromToken(newTokens.accessToken);
        await _saveTokens(newTokens, expectedEpoch: epoch);
        if (_closed || epoch != _sessionEpoch) {
          if (!completer.isCompleted) {
            completer.completeError(const AuthNotAuthenticatedException());
          }
          return;
        }
        _updateState(Authenticated(user));
        if (!completer.isCompleted) completer.complete();
      } catch (e) {
        if (_closed || epoch != _sessionEpoch) {
          if (!completer.isCompleted) {
            completer.completeError(const AuthNotAuthenticatedException());
          }
          return;
        }
        // If refresh failed with invalid credentials, logout.
        if (e is AuthInvalidCredentialsException) {
          await logout();
          if (!completer.isCompleted) {
            completer.completeError(const AuthNotAuthenticatedException());
          }
        } else {
          // Transient error, just complete error
          if (!completer.isCompleted) completer.completeError(e);
        }
      }
    }();

    return completer.future;
  }

  AuthUser _userFromToken(String accessToken) {
    final parts = accessToken.split('.');
    if (parts.length != 3) {
      throw const FormatException('Invalid JWT');
    }
    final payload = jsonDecode(
      utf8.decode(base64Url.decode(base64Url.normalize(parts[1]))),
    );

    final List<UserRole> roles = [];
    if (payload['roles'] case List rolesList) {
      for (final roleData in rolesList) {
        if (roleData case {'role': String role}) {
          roles.add(UserRole(role: role, scope: roleData['scope'] as String?));
        }
      }
    }

    if (payload case {'sub': String userId, 'name': String? name}) {
      return AuthUser(id: userId, name: name, roles: roles);
    }

    throw AuthUnknownException('Could not parse user from token');
  }
}
