import 'dart:async';
import 'dart:collection';
import 'dart:convert';

import 'package:cryptography/cryptography.dart' show Argon2id, SecretKeyData;

import 'credential_exceptions.dart';

/// Default maximum allowed password length in UTF-8 bytes.
const int defaultMaxPasswordBytes = 1024;

/// Compares two byte lists in constant time without early exit.
bool constantTimeEquals(List<int> a, List<int> b) {
  var diff = a.length ^ b.length;
  final maxLen = a.length > b.length ? a.length : b.length;
  for (var i = 0; i < maxLen; i++) {
    final ai = i < a.length ? a[i] : 0;
    final bi = i < b.length ? b[i] : 0;
    diff |= ai ^ bi;
  }
  return diff == 0;
}

/// Enforces an upper bound on [password] UTF-8 byte length before encoding.
///
/// Uses an O(1) UTF-16 code-unit pre-check (every UTF-16 code unit encodes to
/// at least 1 UTF-8 byte) to reject oversized strings without allocating a
/// multi-megabyte UTF-8 buffer.
void validatePasswordBytes(
  String password, {
  int maxPasswordBytes = defaultMaxPasswordBytes,
}) {
  if (password.length > maxPasswordBytes) {
    throw const InvalidCredentialsException('Password exceeds maximum length');
  }
  if (utf8.encode(password).length > maxPasswordBytes) {
    throw const InvalidCredentialsException('Password exceeds maximum length');
  }
}

/// Bounded FIFO async semaphore used to cap concurrent password hashes.
final class AsyncHashSemaphore {
  final int maxConcurrent;
  final int maxPending;
  int _active = 0;
  final Queue<Completer<void>> _waiters = Queue<Completer<void>>();

  AsyncHashSemaphore({required this.maxConcurrent, required this.maxPending}) {
    if (maxConcurrent <= 0) {
      throw ArgumentError.value(
        maxConcurrent,
        'maxConcurrent',
        'must be positive',
      );
    }
    if (maxPending < 0) {
      throw ArgumentError.value(
        maxPending,
        'maxPending',
        'must be non-negative',
      );
    }
  }

  /// Runs [action] once a concurrency slot is available.
  ///
  /// Throws [HashingOverloadException] immediately if [maxPending] queued
  /// callers are already waiting.
  Future<T> run<T>(Future<T> Function() action) async {
    if (_active >= maxConcurrent) {
      if (_waiters.length >= maxPending) {
        throw const HashingOverloadException();
      }
      final waiter = Completer<void>();
      _waiters.addLast(waiter);
      await waiter.future;
    } else {
      _active++;
    }

    try {
      return await action();
    } finally {
      if (_waiters.isNotEmpty) {
        _waiters.removeFirst().complete();
      } else {
        _active--;
      }
    }
  }
}

/// Interface for password hashing and salt generation.
abstract interface class HashAdapter {
  /// Generates a new random salt.
  Future<List<int>> salt();

  /// Hashes a [password] with the given [salt].
  Future<List<int>> hash(String password, List<int> salt);
}

/// Optional interface for [HashAdapter] implementations that encode hashes in a
/// self-describing format (such as PHC strings) with parameter agility.
abstract interface class PhcHashAdapter implements HashAdapter {
  /// Hashes [password] with a fresh random salt and returns the encoded hash
  /// string alongside the base64-encoded salt.
  Future<({String hash, String salt})> hashPassword(String password);

  /// Verifies [password] against [storedHash] and [storedSalt].
  Future<bool> verify({
    required String password,
    required String storedHash,
    required String storedSalt,
  });

  /// Returns `true` if [storedHash] uses legacy encoding or outdated parameters
  /// compared to this adapter's current configuration.
  bool needsRehash(String storedHash);
}

/// Default verification helpers available on any [HashAdapter].
///
/// Kept as an extension rather than added to [HashAdapter] directly so existing
/// `implements HashAdapter` classes remain source-compatible.
extension HashAdapterVerification on HashAdapter {
  /// Verifies [password] against [storedHash] and [storedSalt].
  ///
  /// Delegates to [PhcHashAdapter.verify] when supported; otherwise decodes
  /// base64 [storedSalt] and [storedHash], hashes [password], and compares
  /// digests in constant time.
  Future<bool> verify({
    required String password,
    required String storedHash,
    required String storedSalt,
  }) async {
    if (this case final PhcHashAdapter phc) {
      return phc.verify(
        password: password,
        storedHash: storedHash,
        storedSalt: storedSalt,
      );
    }

    final List<int> saltBytes;
    final List<int> expectedHashBytes;
    try {
      saltBytes = base64.decode(storedSalt);
      expectedHashBytes = base64.decode(storedHash);
    } on FormatException {
      return false;
    }

    final hashBytes = await hash(password, saltBytes);
    return constantTimeEquals(hashBytes, expectedHashBytes);
  }

  /// Returns `true` if [storedHash] should be re-hashed with current settings.
  bool needsRehash(String storedHash) {
    if (this case final PhcHashAdapter phc) {
      return phc.needsRehash(storedHash);
    }
    return false;
  }
}

/// An Argon2id implementation of password hashing.
final class Argon2IdHash implements PhcHashAdapter {
  /// Minimum safe memory cost in KiB (8 MiB).
  static const int minMemoryKiB = 8 * 1024;

  /// Maximum memory cost in KiB accepted when verifying stored PHC strings.
  static const int maxVerifyMemoryKiB = 512 * 1024;

  /// Minimum safe iteration count.
  static const int minIterations = 2;

  /// Maximum iteration count accepted when verifying stored PHC strings.
  static const int maxVerifyIterations = 64;

  /// Minimum lane/parallelism factor.
  static const int minParallelism = 1;

  /// Maximum parallelism factor accepted when verifying stored PHC strings.
  static const int maxVerifyParallelism = 16;

  /// Minimum output hash length in bytes.
  static const int minHashLength = 16;

  /// Maximum output hash length in bytes.
  static const int maxHashLength = 128;

  static const String _phcPrefix = r'$argon2id$';

  /// Memory cost in KiB (default 32 MiB).
  final int memory;

  /// Iteration (time cost) count (default 3).
  final int iterations;

  /// Parallelism / lane count (default 4).
  final int parallelism;

  /// Derived hash length in bytes (default 32).
  final int hashLength;

  /// Maximum accepted password UTF-8 byte length (default 1024).
  final int maxPasswordBytes;

  /// Maximum concurrent Argon2id derivations allowed simultaneously.
  final int maxConcurrentHashes;

  /// Maximum queued derivations waiting for a concurrency slot.
  final int maxPendingHashes;

  final Argon2id _argon2;
  final AsyncHashSemaphore _semaphore;

  /// Creates an [Argon2IdHash] with configurable parameters and concurrency
  /// limits.
  ///
  /// Throws [ArgumentError] if any parameter falls below safe minimums.
  Argon2IdHash({
    this.memory = 32 * 1024, // 32 MiB
    this.iterations = 3,
    this.parallelism = 4,
    this.hashLength = 32,
    this.maxPasswordBytes = defaultMaxPasswordBytes,
    this.maxConcurrentHashes = 4,
    this.maxPendingHashes = 64,
  }) : _argon2 = Argon2id(
         parallelism: _validateParallelism(parallelism),
         memory: _validateMemory(memory, parallelism),
         iterations: _validateIterations(iterations),
         hashLength: _validateHashLength(hashLength),
       ),
       _semaphore = AsyncHashSemaphore(
         maxConcurrent: maxConcurrentHashes,
         maxPending: maxPendingHashes,
       ) {
    if (maxPasswordBytes <= 0) {
      throw ArgumentError.value(
        maxPasswordBytes,
        'maxPasswordBytes',
        'must be positive',
      );
    }
  }

  static int _validateParallelism(int parallelism) {
    if (parallelism < minParallelism || parallelism > maxVerifyParallelism) {
      throw ArgumentError.value(
        parallelism,
        'parallelism',
        'must be between $minParallelism and $maxVerifyParallelism',
      );
    }
    return parallelism;
  }

  static int _validateMemory(int memory, int parallelism) {
    if (memory < minMemoryKiB || memory < 8 * parallelism) {
      throw ArgumentError.value(
        memory,
        'memory',
        'must be at least $minMemoryKiB KiB and at least 8 * parallelism',
      );
    }
    if (memory > maxVerifyMemoryKiB) {
      throw ArgumentError.value(
        memory,
        'memory',
        'must not exceed $maxVerifyMemoryKiB KiB',
      );
    }
    return memory;
  }

  static int _validateIterations(int iterations) {
    if (iterations < minIterations || iterations > maxVerifyIterations) {
      throw ArgumentError.value(
        iterations,
        'iterations',
        'must be between $minIterations and $maxVerifyIterations',
      );
    }
    return iterations;
  }

  static int _validateHashLength(int hashLength) {
    if (hashLength < minHashLength || hashLength > maxHashLength) {
      throw ArgumentError.value(
        hashLength,
        'hashLength',
        'must be between $minHashLength and $maxHashLength bytes',
      );
    }
    return hashLength;
  }

  /// Generates a 16-byte random salt.
  @override
  Future<List<int>> salt() async => SecretKeyData.random(length: 16).bytes;

  /// Hashes a [password] using Argon2id with the given [salt].
  @override
  Future<List<int>> hash(String password, List<int> salt) async {
    validatePasswordBytes(password, maxPasswordBytes: maxPasswordBytes);
    return _semaphore.run(
      () async => (await _argon2.deriveKeyFromPassword(
        password: password,
        nonce: salt,
      )).extractBytes(),
    );
  }

  /// Hashes [password] with a fresh 16-byte random salt and formats the output
  /// as a self-describing PHC string (`$argon2id$v=19$m=...,t=...,p=...$...`).
  @override
  Future<({String hash, String salt})> hashPassword(String password) async {
    validatePasswordBytes(password, maxPasswordBytes: maxPasswordBytes);
    final saltBytes = await salt();
    final digestBytes = await hash(password, saltBytes);
    final phc =
        '${_phcPrefix}v=19\$m=$memory,t=$iterations,p=$parallelism'
        '\$${_b64NoPad(saltBytes)}\$${_b64NoPad(digestBytes)}';
    return (hash: phc, salt: base64.encode(saltBytes));
  }

  /// Verifies [password] against either a self-describing PHC [storedHash] or
  /// a legacy raw base64 ([storedSalt], [storedHash]) pair.
  @override
  Future<bool> verify({
    required String password,
    required String storedHash,
    required String storedSalt,
  }) async {
    validatePasswordBytes(password, maxPasswordBytes: maxPasswordBytes);

    if (storedHash.startsWith(_phcPrefix)) {
      final parsed = _parsePhc(storedHash);
      if (parsed == null) return false;

      final derived = await _semaphore.run(() async {
        final algorithm =
            parsed.memory == memory &&
                parsed.iterations == iterations &&
                parsed.parallelism == parallelism &&
                parsed.hash.length == hashLength
            ? _argon2
            : Argon2id(
                memory: parsed.memory,
                iterations: parsed.iterations,
                parallelism: parsed.parallelism,
                hashLength: parsed.hash.length,
              );
        return (await algorithm.deriveKeyFromPassword(
          password: password,
          nonce: parsed.salt,
        )).extractBytes();
      });
      return constantTimeEquals(derived, parsed.hash);
    }

    // Legacy raw base64 (salt, hash) record verification.
    final List<int> saltBytes;
    final List<int> expectedHashBytes;
    try {
      saltBytes = base64.decode(storedSalt);
      expectedHashBytes = base64.decode(storedHash);
    } on FormatException {
      return false;
    }

    final derived = await hash(password, saltBytes);
    return constantTimeEquals(derived, expectedHashBytes);
  }

  @override
  bool needsRehash(String storedHash) {
    final parsed = _parsePhc(storedHash);
    if (parsed == null) return true;
    return parsed.memory != memory ||
        parsed.iterations != iterations ||
        parsed.parallelism != parallelism ||
        parsed.hash.length != hashLength;
  }

  static String _b64NoPad(List<int> bytes) =>
      base64.encode(bytes).replaceAll('=', '');

  static ({
    int memory,
    int iterations,
    int parallelism,
    List<int> salt,
    List<int> hash,
  })?
  _parsePhc(String phc) {
    if (!phc.startsWith(_phcPrefix)) return null;
    final parts = phc.split(r'$');
    if (parts.length != 6 ||
        parts[0].isNotEmpty ||
        parts[1] != 'argon2id' ||
        parts[2] != 'v=19') {
      return null;
    }

    final paramPairs = parts[3].split(',');
    if (paramPairs.length != 3) return null;

    int? parsedM;
    int? parsedT;
    int? parsedP;
    for (final pair in paramPairs) {
      final kv = pair.split('=');
      if (kv.length != 2) return null;
      final value = int.tryParse(kv[1]);
      if (value == null) return null;
      switch (kv[0]) {
        case 'm':
          if (parsedM != null) return null;
          parsedM = value;
        case 't':
          if (parsedT != null) return null;
          parsedT = value;
        case 'p':
          if (parsedP != null) return null;
          parsedP = value;
        default:
          return null;
      }
    }

    if (parsedM == null || parsedT == null || parsedP == null) return null;
    if (parsedM < 8 ||
        parsedM > maxVerifyMemoryKiB ||
        parsedT < 1 ||
        parsedT > maxVerifyIterations ||
        parsedP < 1 ||
        parsedP > maxVerifyParallelism ||
        parsedM < 8 * parsedP) {
      return null;
    }

    try {
      final salt = base64.decode(base64.normalize(parts[4]));
      final hash = base64.decode(base64.normalize(parts[5]));
      if (salt.isEmpty || hash.isEmpty || hash.length > maxHashLength) {
        return null;
      }
      return (
        memory: parsedM,
        iterations: parsedT,
        parallelism: parsedP,
        salt: salt,
        hash: hash,
      );
    } on FormatException {
      return null;
    }
  }
}
