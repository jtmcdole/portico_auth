import 'package:portico_auth_roles/portico_auth_roles.dart';
import 'package:portico_auth_storage_yaml/portico_auth_storage_yaml.dart';
import 'package:test/test.dart';

void main() {
  group(
    'AuthRolesYaml role removal, scope validation, record keys, and inactive-role parity',
    () {
      late AuthRolesYaml roles;

      setUp(() async {
        roles = AuthRolesYaml();
        await roles.createRole(
          const Role(name: 'admin', displayName: 'Admin', description: 'Root'),
        );
        await roles.createRole(
          const Role(name: 'team', displayName: 'Team', description: 'Team'),
        );
      });

      test(
        'unassignAllRolesForUser removes all user assignments and is idempotent',
        () async {
          await roles.assignRole(userId: 'alice', roleName: 'admin');
          await roles.assignRole(
            userId: 'alice',
            roleName: 'team',
            scope: 'org:1',
          );
          await roles.assignRole(userId: 'bob', roleName: 'admin');

          final updates = <String>[];
          roles.onYamlUpdate = updates.add;

          await roles.unassignAllRolesForUser('alice');
          expect(updates, hasLength(1));
          expect(await roles.getUserAssignments('alice'), isEmpty);
          expect(await roles.getUserAssignments('bob'), hasLength(1));

          // Idempotent call with no remaining assignments does not emit rewrite.
          await roles.unassignAllRolesForUser('alice');
          expect(updates, hasLength(1));
        },
      );

      test(
        'rejects empty/whitespace scope and invalid userId/roleName',
        () async {
          for (final badScope in ['', ' ', '   ', 's\n1']) {
            await expectLater(
              () => roles.assignRole(
                userId: 'alice',
                roleName: 'admin',
                scope: badScope,
              ),
              throwsArgumentError,
            );
            await expectLater(
              () => roles.unassignRole(
                userId: 'alice',
                roleName: 'admin',
                scope: badScope,
              ),
              throwsArgumentError,
            );
          }

          for (final badId in ['', '   ', 'u\n1', 'u\x001']) {
            await expectLater(
              () => roles.assignRole(userId: badId, roleName: 'admin'),
              throwsArgumentError,
            );
            await expectLater(
              () => roles.assignRole(userId: 'alice', roleName: badId),
              throwsArgumentError,
            );
          }
        },
      );

      test(
        'does not collide on + delimiter in userId, roleName, or scope',
        () async {
          await roles.assignRole(
            userId: 'alice',
            roleName: 'admin',
            scope: 'team+1',
          );
          await roles.assignRole(
            userId: 'alice+admin',
            roleName: 'team',
            scope: '1',
          );

          expect(roles.assignments, hasLength(2));

          // Unassigning the colliding tuple must not touch alice's assignment.
          await roles.unassignRole(
            userId: 'alice+admin',
            roleName: 'team',
            scope: '1',
          );
          final remaining = await roles.getUserAssignments('alice');
          expect(remaining, hasLength(1));
          expect(remaining.single.roleName, 'admin');
          expect(remaining.single.scope, 'team+1');
        },
      );

      test(
        'rejects missing/inactive roles on assignRole and filters inactive in getUserAssignments',
        () async {
          await roles.createRole(
            const Role(
              name: 'retired',
              displayName: 'Retired',
              description: 'Old',
              isActive: false,
            ),
          );

          await expectLater(
            () => roles.assignRole(userId: 'alice', roleName: 'missing'),
            throwsA(isA<RoleDoesNotExistException>()),
          );
          await expectLater(
            () => roles.assignRole(userId: 'alice', roleName: 'retired'),
            throwsA(isA<RoleInactiveException>()),
          );

          await roles.assignRole(userId: 'alice', roleName: 'admin');
          await roles.assignRole(
            userId: 'alice',
            roleName: 'retired',
            allowInactive: true,
          );

          expect(await roles.getUserAssignments('alice'), hasLength(1));
          expect(
            await roles.getUserAssignments('alice', includeInactive: true),
            hasLength(2),
          );
        },
      );
    },
  );

  group('AuthTokensYaml record keys prevent + delimiter collisions', () {
    test('serial and userId containing + do not collide', () async {
      final tokens = AuthTokensYaml();
      final now = DateTime.utc(2026, 6, 1, 12);

      await tokens.recordRefreshToken(
        serial: 'a',
        userId: 'b+c',
        initial: now,
        lastUpdate: now,
        counter: 1,
        name: 'tok1',
      );
      await tokens.recordRefreshToken(
        serial: 'a+b',
        userId: 'c',
        initial: now,
        lastUpdate: now,
        counter: 7,
        name: 'tok2',
      );

      expect(await tokens.getRefreshTokenCounter(serial: 'a', userId: 'b+c'), [
        1,
      ]);
      expect(await tokens.getRefreshTokenCounter(serial: 'a+b', userId: 'c'), [
        7,
      ]);

      await tokens.invalidateRefreshToken(serial: 'a+b', userId: 'c');
      expect(await tokens.getRefreshTokenCounter(serial: 'a', userId: 'b+c'), [
        1,
      ]);
      expect(
        await tokens.getRefreshTokenCounter(serial: 'a+b', userId: 'c'),
        isEmpty,
      );
    });
  });
}
