import 'dart:async';
import 'dart:convert';
import 'package:crypto/crypto.dart';
import 'package:portico_auth_credentials/portico_auth_credentials.dart';
import 'package:test/test.dart';

class _SpyHashAdapter implements HashAdapter {
  int hashCalls = 0;
  int saltCalls = 0;
  final List<int> saltLengths = [];
  Future<void> Function()? onHashStart;

  @override
  Future<List<int>> salt() async {
    saltCalls++;
    return List<int>.generate(16, (i) => (saltCalls + i) & 0xff);
  }

  @override
  Future<List<int>> hash(String password, List<int> salt) async {
    hashCalls++;
    saltLengths.add(salt.length);
    if (onHashStart != null) {
      await onHashStart!();
    }
    return sha256
        .convert(utf8.encode('$password:${base64.encode(salt)}'))
        .bytes;
  }
}

class _SpyStorage implements AuthCredentialsStorageAdapter {
  final _inner = AuthCredentialsInMemoryStorage();
  int getPasswordHashCalls = 0;

  @override
  Future<void> createUser({
    required String userId,
    required String salt,
    required String hash,
    required DateTime creationTime,
  }) => _inner.createUser(
    userId: userId,
    salt: salt,
    hash: hash,
    creationTime: creationTime,
  );

  @override
  Future<void> deleteUser(String userId) => _inner.deleteUser(userId);

  @override
  Future<CredentialHash> getPasswordHash(String userId) {
    getPasswordHashCalls++;
    return _inner.getPasswordHash(userId);
  }

  @override
  Future<void> updatePassword({
    required String userId,
    required String salt,
    required String hash,
  }) => _inner.updatePassword(userId: userId, salt: salt, hash: hash);
}

void main() {
  group('Timing side-channel equalization on missing user', () {
    test(
      'verifyCredentials runs dummy hash with 16-byte salt before rethrowing UserDoesNotExistException',
      () async {
        final hasher = _SpyHashAdapter();
        final storage = AuthCredentialsInMemoryStorage();
        final mgr = AuthCredentialsManager(storage: storage, hasher: hasher);

        await expectLater(
          () => mgr.verifyCredentials('missing@example.com', 'somePassword123'),
          throwsA(isA<UserDoesNotExistException>()),
        );

        expect(hasher.hashCalls, 1);
        expect(hasher.saltLengths, [16]);
      },
    );
  });

  group('AuthValidation boolean return values are enforced', () {
    test('registerUser rejects when validator returns false', () async {
      final storage = AuthCredentialsInMemoryStorage();
      final hasher = _SpyHashAdapter();

      final badPassMgr = AuthCredentialsManager(
        storage: storage,
        hasher: hasher,
        validator: AuthValidation(user: (_) => true, password: (_) => false),
      );
      await expectLater(
        () => badPassMgr.registerUser('alice@example.com', 'Password123!'),
        throwsA(isA<InvalidCredentialsException>()),
      );
      expect(hasher.hashCalls, 0);

      final badUserMgr = AuthCredentialsManager(
        storage: storage,
        hasher: hasher,
        validator: AuthValidation(user: (_) => false, password: (_) => true),
      );
      await expectLater(
        () => badUserMgr.registerUser('alice@example.com', 'Password123!'),
        throwsA(isA<InvalidCredentialsException>()),
      );
      expect(hasher.hashCalls, 0);
    });

    test(
      'updatePassword rejects when password validator returns false',
      () async {
        final storage = AuthCredentialsInMemoryStorage();
        final hasher = _SpyHashAdapter();
        var allowPassword = true;
        final mgr = AuthCredentialsManager(
          storage: storage,
          hasher: hasher,
          validator: AuthValidation(
            user: (_) => true,
            password: (_) => allowPassword,
          ),
        );

        await mgr.registerUser('alice@example.com', 'OldPassword123!');
        allowPassword = false;
        final callsBefore = hasher.hashCalls;

        await expectLater(
          () => mgr.updatePassword(
            'alice@example.com',
            'OldPassword123!',
            'RejectedNewPass123!',
          ),
          throwsA(isA<InvalidCredentialsException>()),
        );
        // Must fail fast before running verifyCredentials.
        expect(hasher.hashCalls, callsBefore);
      },
    );
  });

  group('Password byte cap, fail-fast ordering, and concurrency semaphore', () {
    test(
      'rejects oversized passwords in O(1) before DB lookup or hashing',
      () async {
        final storage = _SpyStorage();
        final hasher = _SpyHashAdapter();
        final mgr = AuthCredentialsManager(
          storage: storage,
          hasher: hasher,
          maxPasswordBytes: 64,
        );

        await mgr.registerUser('alice@example.com', 'ValidPassword123');
        final hashCallsAfterReg = hasher.hashCalls;
        final dbCallsAfterReg = storage.getPasswordHashCalls;

        // 1) ASCII string exceeding code-unit cap (O(1) guard).
        final hugeAscii = 'A' * 200000;
        await expectLater(
          () => mgr.registerUser('bob@example.com', hugeAscii),
          throwsA(isA<InvalidCredentialsException>()),
        );
        await expectLater(
          () => mgr.verifyCredentials('alice@example.com', hugeAscii),
          throwsA(isA<InvalidCredentialsException>()),
        );
        await expectLater(
          () => mgr.updatePassword(
            'alice@example.com',
            'ValidPassword123',
            hugeAscii,
          ),
          throwsA(isA<InvalidCredentialsException>()),
        );

        // 2) Multi-byte UTF-8 string under code-unit cap (30 code units) but > 64 UTF-8 bytes (90 bytes).
        final multibyte = '€' * 30;
        expect(multibyte.length, lessThanOrEqualTo(64));
        expect(utf8.encode(multibyte).length, greaterThan(64));
        await expectLater(
          () => mgr.verifyCredentials('alice@example.com', multibyte),
          throwsA(isA<InvalidCredentialsException>()),
        );

        expect(hasher.hashCalls, hashCallsAfterReg);
        expect(storage.getPasswordHashCalls, dbCallsAfterReg);
      },
    );

    test('Argon2IdHash directly enforces maxPasswordBytes', () async {
      final argon = Argon2IdHash(
        memory: 8 * 1024,
        iterations: 2,
        parallelism: 1,
        maxPasswordBytes: 32,
      );
      final salt = await argon.salt();

      await expectLater(
        () => argon.hash('A' * 33, salt),
        throwsA(isA<InvalidCredentialsException>()),
      );
      await expectLater(
        () => argon.hash('€' * 12, salt),
        throwsA(isA<InvalidCredentialsException>()),
      );
    });

    test(
      'registerUser fails fast on existing user without running hasher',
      () async {
        final storage = AuthCredentialsInMemoryStorage();
        final hasher = _SpyHashAdapter();
        final mgr = AuthCredentialsManager(storage: storage, hasher: hasher);

        await mgr.registerUser('alice@example.com', 'Password123!');
        final callsAfterFirst = hasher.hashCalls;

        await expectLater(
          () => mgr.registerUser('alice@example.com', 'AnotherPass123!'),
          throwsA(isA<UserAlreadyExistsException>()),
        );
        expect(hasher.hashCalls, callsAfterFirst);
      },
    );

    test(
      'updatePassword validates newPassword before calling verifyCredentials',
      () async {
        final storage = _SpyStorage();
        final hasher = _SpyHashAdapter();
        final mgr = AuthCredentialsManager(storage: storage, hasher: hasher);

        await mgr.registerUser('alice@example.com', 'Password123!');
        final hashCalls = hasher.hashCalls;
        final dbCalls = storage.getPasswordHashCalls;

        await expectLater(
          () => mgr.updatePassword('alice@example.com', 'wrongOld', 'short'),
          throwsA(isA<InvalidCredentialsException>()),
        );
        expect(hasher.hashCalls, hashCalls);
        expect(storage.getPasswordHashCalls, dbCalls);
      },
    );

    test(
      'concurrency semaphore caps active hashes and throws HashingOverloadException on queue overflow',
      () async {
        final gates = <Completer<void>>[];
        var active = 0;
        var maxObservedActive = 0;

        final hasher = _SpyHashAdapter()
          ..onHashStart = () async {
            active++;
            if (active > maxObservedActive) maxObservedActive = active;
            final c = Completer<void>();
            gates.add(c);
            await c.future;
            active--;
          };

        final storage = AuthCredentialsInMemoryStorage();
        final mgr = AuthCredentialsManager(
          storage: storage,
          hasher: hasher,
          maxConcurrentHashes: 2,
          maxPendingHashes: 1,
        );

        // Launch 4 concurrent operations: 2 active, 1 queued, 4th overflows immediately.
        final f1 = mgr.verifyCredentials('u1@example.com', 'password123');
        final f2 = mgr.verifyCredentials('u2@example.com', 'password123');
        final f3 = mgr.verifyCredentials('u3@example.com', 'password123');
        final f4 = mgr.verifyCredentials('u4@example.com', 'password123');

        await expectLater(f4, throwsA(isA<HashingOverloadException>()));
        await Future<void>.delayed(Duration.zero);
        expect(maxObservedActive, 2);
        expect(gates, hasLength(2));

        // Complete first two -> queued f3 starts.
        gates[0].complete();
        gates[1].complete();
        await expectLater(f1, throwsA(isA<UserDoesNotExistException>()));
        await expectLater(f2, throwsA(isA<UserDoesNotExistException>()));
        await Future<void>.delayed(Duration.zero);
        expect(gates, hasLength(3));
        expect(maxObservedActive, 2);

        gates[2].complete();
        await expectLater(f3, throwsA(isA<UserDoesNotExistException>()));
      },
    );
  });

  group('userId validation, normalization, and PHC Argon2id parameter agility', () {
    test(
      'rejects control chars, leading/trailing whitespace, and overlong userId',
      () async {
        final storage = AuthCredentialsInMemoryStorage();
        final hasher = _SpyHashAdapter();
        final mgr = AuthCredentialsManager(
          storage: storage,
          hasher: hasher,
          maxUserIdLength: 32,
        );

        final badUserIds = [
          'alice\r\nbob',
          'alice\nbob',
          'alice\x00bob',
          'alice\x7fbob',
          ' alice@example.com',
          'alice@example.com ',
          '\talice@example.com',
        ];

        for (final bad in [...badUserIds, 'a' * 33]) {
          await expectLater(
            () => mgr.registerUser(bad, 'Password123!'),
            throwsA(isA<InvalidCredentialsException>()),
            reason: 'registerUser should reject userId: ${jsonEncode(bad)}',
          );
          await expectLater(
            () => mgr.verifyCredentials(bad, 'Password123!'),
            throwsA(isA<InvalidCredentialsException>()),
            reason:
                'verifyCredentials should reject userId: ${jsonEncode(bad)}',
          );
        }

        for (final bad in [...badUserIds, 'a' * 257]) {
          expect(
            () => AuthValidation.validateUsername(bad),
            throwsA(isA<InvalidCredentialsException>()),
            reason: 'validateUsername should reject: ${jsonEncode(bad)}',
          );
        }
        expect(hasher.hashCalls, 0);
      },
    );

    test(
      'supports optional normalizeUserId hook while keeping default exact',
      () async {
        final exactStorage = AuthCredentialsInMemoryStorage();
        final exactMgr = AuthCredentialsManager(
          storage: exactStorage,
          hasher: _SpyHashAdapter(),
        );
        await exactMgr.registerUser('Alice@Example.com', 'Password123!');
        await expectLater(
          () => exactMgr.verifyCredentials('alice@example.com', 'Password123!'),
          throwsA(isA<UserDoesNotExistException>()),
        );

        final lowerStorage = AuthCredentialsInMemoryStorage();
        final lowerMgr = AuthCredentialsManager(
          storage: lowerStorage,
          hasher: _SpyHashAdapter(),
          normalizeUserId: (id) => id.toLowerCase(),
        );
        await lowerMgr.registerUser('Alice@Example.com', 'Password123!');
        expect(
          await lowerMgr.verifyCredentials('ALICE@example.com', 'Password123!'),
          isTrue,
        );
        await lowerMgr.updatePassword(
          'ALICE@EXAMPLE.COM',
          'Password123!',
          'NewPassword456!',
        );
        expect(
          await lowerMgr.verifyCredentials(
            'alice@example.com',
            'NewPassword456!',
          ),
          isTrue,
        );
        await lowerMgr.deleteUser('Alice@Example.com');
        expect(lowerStorage.users, isEmpty);
      },
    );

    test('Argon2IdHash rejects unsafe parameter minimums', () {
      expect(() => Argon2IdHash(memory: 32), throwsArgumentError);
      expect(() => Argon2IdHash(iterations: 1), throwsArgumentError);
      expect(() => Argon2IdHash(parallelism: 0), throwsArgumentError);
      expect(() => Argon2IdHash(hashLength: 8), throwsArgumentError);
      expect(() => Argon2IdHash(maxConcurrentHashes: 0), throwsArgumentError);
      expect(() => Argon2IdHash(maxPendingHashes: -1), throwsArgumentError);
      expect(() => Argon2IdHash(maxPasswordBytes: 0), throwsArgumentError);
    });

    test(
      'Argon2IdHash emits PHC strings, verifies across parameter upgrades, verifies legacy base64, and reports needsRehash',
      () async {
        final storage = AuthCredentialsInMemoryStorage();
        final v1Hasher = Argon2IdHash(
          memory: 8 * 1024,
          iterations: 2,
          parallelism: 1,
          hashLength: 32,
        );
        final v1Mgr = AuthCredentialsManager(
          storage: storage,
          hasher: v1Hasher,
        );

        await v1Mgr.registerUser('alice@example.com', 'CorrectHorse1!');
        final storedPhc = await storage.getPasswordHash('alice@example.com');
        expect(storedPhc.hash, startsWith(r'$argon2id$v=19$m=8192,t=2,p=1$'));
        expect(v1Hasher.needsRehash(storedPhc.hash), isFalse);
        expect(
          await v1Mgr.verifyCredentials('alice@example.com', 'CorrectHorse1!'),
          isTrue,
        );

        // Upgrade parameters: v2 verifier still verifies v1 PHC hash and flags needsRehash.
        final v2Hasher = Argon2IdHash(
          memory: 16 * 1024,
          iterations: 2,
          parallelism: 1,
          hashLength: 32,
        );
        final v2Mgr = AuthCredentialsManager(
          storage: storage,
          hasher: v2Hasher,
        );
        expect(v2Hasher.needsRehash(storedPhc.hash), isTrue);
        expect(
          await v2Mgr.verifyCredentials('alice@example.com', 'CorrectHorse1!'),
          isTrue,
        );
        await expectLater(
          () => v2Mgr.verifyCredentials('alice@example.com', 'WrongPass1!'),
          throwsA(isA<InvalidCredentialsException>()),
        );

        // Legacy raw base64 (salt, hash) record verification.
        final legacySalt = await v1Hasher.salt();
        final legacyDigest = await v1Hasher.hash('LegacyPass123!', legacySalt);
        await storage.createUser(
          userId: 'legacy@example.com',
          salt: base64.encode(legacySalt),
          hash: base64.encode(legacyDigest),
          creationTime: DateTime.utc(2025, 1, 1),
        );
        final storedLegacy = await storage.getPasswordHash(
          'legacy@example.com',
        );
        expect(storedLegacy.hash, isNot(startsWith(r'$argon2id$')));
        expect(v1Hasher.needsRehash(storedLegacy.hash), isTrue);
        expect(
          await v1Mgr.verifyCredentials('legacy@example.com', 'LegacyPass123!'),
          isTrue,
        );
        await expectLater(
          () => v1Mgr.verifyCredentials('legacy@example.com', 'WrongLegacy1!'),
          throwsA(isA<InvalidCredentialsException>()),
        );
      },
    );
  });
}
