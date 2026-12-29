import 'package:portico_auth_roles/portico_auth_roles.dart';
import 'package:portico_auth_storage_sqlite/portico_auth_storage_sqlite.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';
import 'package:test/test.dart';

void main() {
  sqfliteFfiInit();
  databaseFactory = databaseFactoryFfi;

  group(
    'AuthRolesSqlite role removal, scope validation, and inactive-role parity',
    () {
      late Database db;
      late AuthRolesSqlite rolesStorage;

      setUp(() async {
        db = await databaseFactory.openDatabase(inMemoryDatabasePath);
        rolesStorage = AuthRolesSqlite(db);
        await rolesStorage.initialize();
        await rolesStorage.createRole(
          const Role(name: 'admin', displayName: 'Admin', description: 'Root'),
        );
        await rolesStorage.createRole(
          const Role(name: 'editor', displayName: 'Editor', description: 'Ed'),
        );
      });

      tearDown(() async {
        await db.close();
      });

      test(
        'unassignAllRolesForUser removes all user assignments and is idempotent',
        () async {
          await rolesStorage.assignRole(userId: 'alice', roleName: 'admin');
          await rolesStorage.assignRole(
            userId: 'alice',
            roleName: 'editor',
            scope: 'org:1',
          );
          await rolesStorage.assignRole(userId: 'bob', roleName: 'admin');

          await rolesStorage.unassignAllRolesForUser('alice');

          expect(await rolesStorage.getUserAssignments('alice'), isEmpty);
          expect(await rolesStorage.getUserAssignments('bob'), hasLength(1));
          await expectLater(
            rolesStorage.unassignAllRolesForUser('alice'),
            completes,
          );
        },
      );

      test(
        'rejects empty/whitespace scope and preserves global null PK uniqueness',
        () async {
          for (final badScope in ['', ' ', '   ', 'org:1\n']) {
            await expectLater(
              () => rolesStorage.assignRole(
                userId: 'alice',
                roleName: 'admin',
                scope: badScope,
              ),
              throwsArgumentError,
            );
            await expectLater(
              () => rolesStorage.unassignRole(
                userId: 'alice',
                roleName: 'admin',
                scope: badScope,
              ),
              throwsArgumentError,
            );
          }

          // Duplicate global (null scope) assignments collapse to 1 row via internal '' sentinel.
          await rolesStorage.assignRole(userId: 'alice', roleName: 'admin');
          await rolesStorage.assignRole(userId: 'alice', roleName: 'admin');
          final assignments = await rolesStorage.getUserAssignments('alice');
          expect(assignments, hasLength(1));
          expect(assignments.single.scope, isNull);
        },
      );

      test('rejects invalid userId and roleName at adapter boundary', () async {
        for (final bad in ['', '   ', 'a\nb', 'a\x00b']) {
          await expectLater(
            () => rolesStorage.assignRole(userId: bad, roleName: 'admin'),
            throwsArgumentError,
          );
          await expectLater(
            () => rolesStorage.assignRole(userId: 'alice', roleName: bad),
            throwsArgumentError,
          );
        }
      });

      test(
        'assignRole rejects missing/inactive roles cleanly and getUserAssignments filters inactive by default',
        () async {
          await rolesStorage.createRole(
            const Role(
              name: 'retired',
              displayName: 'Retired',
              description: 'Old',
              isActive: false,
            ),
          );

          await expectLater(
            () => rolesStorage.assignRole(userId: 'alice', roleName: 'missing'),
            throwsA(isA<RoleDoesNotExistException>()),
          );
          await expectLater(
            () => rolesStorage.assignRole(userId: 'alice', roleName: 'retired'),
            throwsA(isA<RoleInactiveException>()),
          );

          await rolesStorage.assignRole(userId: 'alice', roleName: 'admin');
          await rolesStorage.assignRole(
            userId: 'alice',
            roleName: 'retired',
            allowInactive: true,
          );

          final activeOnly = await rolesStorage.getUserAssignments('alice');
          expect(activeOnly, hasLength(1));
          expect(activeOnly.single.roleName, 'admin');

          final withInactive = await rolesStorage.getUserAssignments(
            'alice',
            includeInactive: true,
          );
          expect(withInactive, hasLength(2));
        },
      );
    },
  );

  group('Sanitized DatabaseException omits bound SQL secrets', () {
    test(
      'AuthCredentialsSqlite, AuthRolesSqlite, and AuthTokensSqlite never leak SQL args',
      () async {
        final db = await databaseFactory.openDatabase(inMemoryDatabasePath);
        final creds = AuthCredentialsSqlite(db);
        final roles = AuthRolesSqlite(db);
        final tokens = AuthTokensSqlite(db);
        // Deliberately do NOT initialize tables so SQLite throws DatabaseException on queries.

        const secretSalt = 'SUPER_SECRET_SALT_BASE64_1234';
        const secretHash = r'$argon2id$v=19$m=32768,t=3,p=4$SECRET_HASH_DATA';
        const secretSerial = 'SUPER_SECRET_SERIAL_TOKEN_999';

        await expectLater(
          () => creds.createUser(
            userId: 'alice',
            salt: secretSalt,
            hash: secretHash,
            creationTime: DateTime.utc(2026),
          ),
          throwsA(
            isA<SqliteStorageException>()
                .having(
                  (e) => e.toString(),
                  'toString',
                  isNot(contains(secretSalt)),
                )
                .having(
                  (e) => e.toString(),
                  'toString',
                  isNot(contains(secretHash)),
                ),
          ),
        );

        await expectLater(
          () => creds.updatePassword(
            userId: 'alice',
            salt: secretSalt,
            hash: secretHash,
          ),
          throwsA(
            isA<SqliteStorageException>()
                .having(
                  (e) => e.toString(),
                  'toString',
                  isNot(contains(secretSalt)),
                )
                .having(
                  (e) => e.toString(),
                  'toString',
                  isNot(contains(secretHash)),
                ),
          ),
        );

        await expectLater(
          () => roles.getUserAssignments('alice'),
          throwsA(isA<SqliteStorageException>()),
        );

        await expectLater(
          () => tokens.recordRefreshToken(
            serial: secretSerial,
            userId: 'alice',
            initial: DateTime.utc(2026),
            lastUpdate: DateTime.utc(2026),
            counter: 1,
            name: 'dev',
          ),
          throwsA(
            isA<SqliteStorageException>().having(
              (e) => e.toString(),
              'toString',
              isNot(contains(secretSerial)),
            ),
          ),
        );

        await db.close();
      },
    );
  });

  group('SQLite table identifier validation and quoting', () {
    test('rejects invalid table names across all 3 SQLite adapters', () async {
      final db = await databaseFactory.openDatabase(inMemoryDatabasePath);
      addTearDown(db.close);

      final badNames = [
        '',
        '123Users',
        'Users; DROP TABLE Credentials;--',
        'bad-name',
        'bad name',
        'table"quote',
      ];

      for (final bad in badNames) {
        expect(
          () => AuthCredentialsSqlite(db, tableName: bad),
          throwsArgumentError,
        );
        expect(
          () => AuthRolesSqlite(db, rolesTableName: bad),
          throwsArgumentError,
        );
        expect(
          () => AuthRolesSqlite(db, assignmentsTableName: bad),
          throwsArgumentError,
        );
        expect(() => AuthTokensSqlite(db, tableName: bad), throwsArgumentError);
      }

      // Valid custom identifiers work end-to-end.
      final validCreds = AuthCredentialsSqlite(db, tableName: 'Custom_Creds_1');
      final validRoles = AuthRolesSqlite(
        db,
        rolesTableName: 'Custom_Roles_1',
        assignmentsTableName: 'Custom_Assign_1',
      );
      final validTokens = AuthTokensSqlite(db, tableName: 'Custom_Tokens_1');
      await validCreds.initialize();
      await validRoles.initialize();
      await validTokens.initialize();

      await validCreds.createUser(
        userId: 'alice',
        salt: 's',
        hash: 'h',
        creationTime: DateTime.utc(2026),
      );
      expect((await validCreds.getPasswordHash('alice')).hash, 'h');
    });
  });
}
