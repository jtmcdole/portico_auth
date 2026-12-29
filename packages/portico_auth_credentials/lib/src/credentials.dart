import 'dart:convert';
import 'dart:math';

import 'package:clock/clock.dart';
import 'package:portico_auth_credentials/src/hash_adapter.dart';

import 'credential_exceptions.dart';
import 'credentials_storage_adapter.dart';

final _controlCharRegex = RegExp(r'[\x00-\x1F\x7F-\x9F]');

/// Default maximum allowed `userId` length in UTF-16 code units.
const int defaultMaxUserIdLength = 256;

/// Provides validation logic for user identifiers and passwords.
final class AuthValidation {
  /// Validates the user identifier (e.g., email or username).
  final bool Function(String user) user;

  /// Validates a username (length >= 3, no control characters, no surrounding whitespace).
  static bool validateUsername(String username) {
    if (username.isEmpty ||
        username.length > defaultMaxUserIdLength ||
        username != username.trim() ||
        _controlCharRegex.hasMatch(username) ||
        username.length < 3) {
      throw const InvalidCredentialsException('invalid username');
    }
    return true;
  }

  /// Validates a password.
  final bool Function(String password) password;

  /// Regular expression for special characters.
  static final specialsRegex = RegExp(
    r'''[!@#$%^&*()_+[\]{};':",./<>?\\|`~=-]''',
  );

  /// Regular expression for digits.
  static final digitsRegex = RegExp(r'\d');

  /// Regular expression for capital letters.
  static final capitalRegex = RegExp(r'[A-Z]');

  /// Regular expression for lowercase letters.
  static final lowerRegex = RegExp(r'[a-z]');

  /// Validates that a password is at least 8 characters long.
  ///
  /// Throws [InvalidCredentialsException] if the password is too short.
  static bool validatePasswordLength(String password) {
    if (password.length < 8) {
      throw const InvalidCredentialsException('Password too short');
    }
    return true;
  }

  /// Validates that a password is at least 8 characters long and contains
  /// at least one special character, digit, capital letter, and lowercase letter.
  ///
  /// Throws [InvalidCredentialsException] if any criteria are not met.
  static bool validatePasswordRigid(String password) {
    if (password.length < 8 ||
        !password.contains(specialsRegex) ||
        !password.contains(digitsRegex) ||
        !password.contains(capitalRegex) ||
        !password.contains(lowerRegex)) {
      throw const InvalidCredentialsException('Password not complex enough');
    }
    return true;
  }

  /// Creates a standard validation with user validation and minimum length check.
  const AuthValidation({
    this.user = validateUsername,
    this.password = validatePasswordLength,
  });

  /// Creates a rigid validation with user validation and strong password requirements.
  const AuthValidation.rigid()
    : user = validateUsername,
      password = validatePasswordRigid;
}

/// Core service for managing user credentials.
class AuthCredentialsManager {
  static final List<int> _dummyHashBytes = List<int>.filled(
    32,
    0,
    growable: false,
  );

  final AuthCredentialsStorageAdapter storage;
  final AuthValidation validator;

  /// Password hashing methods
  final HashAdapter hasher;

  /// Maximum accepted password length in UTF-8 bytes.
  final int maxPasswordBytes;

  /// Maximum accepted `userId` length.
  final int maxUserIdLength;

  /// Optional hook to normalize `userId` values (for example, lowercasing).
  ///
  /// When `null` (the default), `userId` values are stored and matched as-is.
  final String Function(String userId)? normalizeUserId;

  final AsyncHashSemaphore? _semaphore;
  List<int>? _dummySalt;

  AuthCredentialsManager({
    required this.storage,
    this.validator = const AuthValidation(),
    HashAdapter? hasher,
    this.maxPasswordBytes = defaultMaxPasswordBytes,
    this.maxUserIdLength = defaultMaxUserIdLength,
    int? maxConcurrentHashes,
    int? maxPendingHashes,
    this.normalizeUserId,
  }) : hasher =
           hasher ??
           Argon2IdHash(
             maxPasswordBytes: _validatePositive(
               maxPasswordBytes,
               'maxPasswordBytes',
             ),
             maxConcurrentHashes: maxConcurrentHashes ?? 4,
             maxPendingHashes: maxPendingHashes ?? 64,
           ),
       _semaphore = _buildManagerSemaphore(
         hasher: hasher,
         maxConcurrentHashes: maxConcurrentHashes,
         maxPendingHashes: maxPendingHashes,
       ) {
    _validatePositive(maxPasswordBytes, 'maxPasswordBytes');
    _validatePositive(maxUserIdLength, 'maxUserIdLength');
  }

  static int _validatePositive(int value, String name) {
    if (value <= 0) {
      throw ArgumentError.value(value, name, 'must be positive');
    }
    return value;
  }

  static AsyncHashSemaphore? _buildManagerSemaphore({
    required HashAdapter? hasher,
    required int? maxConcurrentHashes,
    required int? maxPendingHashes,
  }) {
    if (hasher == null) {
      // Default Argon2IdHash owns the semaphore.
      return null;
    }
    if (hasher is Argon2IdHash &&
        maxConcurrentHashes == null &&
        maxPendingHashes == null) {
      // Custom Argon2IdHash already enforces its own concurrency semaphore.
      return null;
    }
    return AsyncHashSemaphore(
      maxConcurrent: maxConcurrentHashes ?? 4,
      maxPending: maxPendingHashes ?? 64,
    );
  }

  /// Registers a new user with the given [userId] and [password].
  Future<void> registerUser(String userId, String password) async {
    validatePasswordBytes(password, maxPasswordBytes: maxPasswordBytes);
    final normalizedUserId = _prepareUserId(userId);

    if (!validator.password(password)) {
      throw const InvalidCredentialsException(
        'Password does not meet requirements',
      );
    }
    if (!validator.user(normalizedUserId)) {
      throw const InvalidCredentialsException('invalid username');
    }

    // Fail fast if user already exists before burning Argon2id RAM/CPU.
    var exists = false;
    try {
      await storage.getPasswordHash(normalizedUserId);
      exists = true;
    } on UserDoesNotExistException {
      exists = false;
    }
    if (exists) {
      throw UserAlreadyExistsException(normalizedUserId);
    }

    final (:hash, :salt) = await _hashNewPassword(password);

    await storage.createUser(
      userId: normalizedUserId,
      salt: salt,
      hash: hash,
      creationTime: clock.now().toUtc(),
    );
  }

  /// Verifies if the given [password] is correct for the user with [userId].
  ///
  /// Throws [UserDoesNotExistException] if the user does not exist.
  /// Throws [InvalidCredentialsException] if [password] is incorrect.
  Future<bool> verifyCredentials(String userId, String password) async {
    // Reject oversized passwords in O(1) before DB lookup or hashing.
    validatePasswordBytes(password, maxPasswordBytes: maxPasswordBytes);
    final normalizedUserId = _prepareUserId(userId);
    return _verifyCredentialsNormalized(normalizedUserId, password);
  }

  Future<bool> _verifyCredentialsNormalized(
    String normalizedUserId,
    String password,
  ) async {
    final CredentialHash credentials;
    try {
      credentials = await storage.getPasswordHash(normalizedUserId);
    } on UserDoesNotExistException {
      // Equalize timing side-channel by executing a full dummy hash under the
      // same concurrency gate before rethrowing.
      final dummySalt = _getDummySalt();
      final dummyDigest = await _runHashed(
        () => hasher.hash(password, dummySalt),
      );
      constantTimeEquals(dummyDigest, _dummyHashBytes);
      rethrow;
    }

    final valid = await _runHashed(
      () => hasher.verify(
        password: password,
        storedHash: credentials.hash,
        storedSalt: credentials.salt,
      ),
    );
    if (!valid) throw const InvalidCredentialsException();

    return true;
  }

  /// Updates the password for the user with [userId].
  ///
  /// Validates [newPassword] first, then verifies [oldPassword]. If valid,
  /// generates a new salt and hash for [newPassword] and updates the storage.
  ///
  /// Throws [UserDoesNotExistException] if the user does not exist.
  /// Throws [InvalidCredentialsException] if [oldPassword] is incorrect or
  /// [newPassword] is invalid.
  Future<void> updatePassword(
    String userId,
    String oldPassword,
    String newPassword,
  ) async {
    validatePasswordBytes(newPassword, maxPasswordBytes: maxPasswordBytes);
    if (!validator.password(newPassword)) {
      throw const InvalidCredentialsException(
        'Password does not meet requirements',
      );
    }

    validatePasswordBytes(oldPassword, maxPasswordBytes: maxPasswordBytes);
    final normalizedUserId = _prepareUserId(userId);
    await _verifyCredentialsNormalized(normalizedUserId, oldPassword);

    final (:hash, :salt) = await _hashNewPassword(newPassword);

    await storage.updatePassword(
      userId: normalizedUserId,
      salt: salt,
      hash: hash,
    );
  }

  /// Deletes the user with the given [userId].
  Future<void> deleteUser(String userId) async {
    final normalizedUserId = _prepareUserId(userId);
    await storage.deleteUser(normalizedUserId);
  }

  Future<({String hash, String salt})> _hashNewPassword(String password) async {
    if (hasher case final PhcHashAdapter phc) {
      return _runHashed(() => phc.hashPassword(password));
    }
    final saltBytes = await hasher.salt();
    final hashBytes = await _runHashed(() => hasher.hash(password, saltBytes));
    return (hash: base64.encode(hashBytes), salt: base64.encode(saltBytes));
  }

  Future<T> _runHashed<T>(Future<T> Function() action) {
    final sem = _semaphore;
    if (sem != null) {
      return sem.run(action);
    }
    return action();
  }

  List<int> _getDummySalt() {
    final existing = _dummySalt;
    if (existing != null) return existing;
    final rng = Random.secure();
    final generated = List<int>.generate(
      16,
      (_) => rng.nextInt(256),
      growable: false,
    );
    _dummySalt = generated;
    return generated;
  }

  String _prepareUserId(String rawUserId) {
    if (rawUserId.isEmpty ||
        rawUserId.length > maxUserIdLength ||
        _controlCharRegex.hasMatch(rawUserId)) {
      throw const InvalidCredentialsException('invalid username');
    }
    final normalized = normalizeUserId?.call(rawUserId) ?? rawUserId;
    if (normalized.isEmpty ||
        normalized.length > maxUserIdLength ||
        normalized != normalized.trim() ||
        _controlCharRegex.hasMatch(normalized)) {
      throw const InvalidCredentialsException('invalid username');
    }
    return normalized;
  }
}
