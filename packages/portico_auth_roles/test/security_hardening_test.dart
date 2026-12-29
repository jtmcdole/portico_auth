import 'package:portico_auth_roles/portico_auth_roles.dart';
import 'package:test/test.dart';

void main() {
  late AuthRolesInMemoryStorage storage;
  late AuthRoleManager manager;

  setUp(() async {
    storage = AuthRolesInMemoryStorage();
    manager = AuthRoleManager(storage);
    await manager.createRole(
      name: 'admin',
      displayName: 'Admin',
      description: 'Administrator',
    );
    await manager.createRole(
      name: 'editor',
      displayName: 'Editor',
      description: 'Editor',
    );
  });

  group('Bulk role removal via unassignAllRolesForUser', () {
    test(
      'removes all global and scoped assignments for target user only',
      () async {
        await manager.assignRoleToUser(userId: 'alice', roleName: 'admin');
        await manager.assignRoleToUser(
          userId: 'alice',
          roleName: 'editor',
          scope: 'org:1',
        );
        await manager.assignRoleToUser(userId: 'bob', roleName: 'admin');

        await manager.unassignAllRolesForUser('alice');

        expect(await manager.getUserAssignments('alice'), isEmpty);
        expect(await manager.getUserRoles('alice'), isEmpty);
        expect(await manager.getUserAssignments('bob'), hasLength(1));

        // Idempotent when user has zero assignments.
        await expectLater(manager.unassignAllRolesForUser('alice'), completes);
        await expectLater(manager.unassignAllRolesForUser('nobody'), completes);
      },
    );
  });

  group('Empty/whitespace scope and control-character rejection', () {
    test(
      'rejects empty and whitespace-only scope in manager and adapter',
      () async {
        for (final badScope in ['', ' ', '   ', '\t', 'org:1\n']) {
          await expectLater(
            () => manager.assignRoleToUser(
              userId: 'alice',
              roleName: 'admin',
              scope: badScope,
            ),
            throwsArgumentError,
          );
          await expectLater(
            () => manager.unassignRoleFromUser(
              userId: 'alice',
              roleName: 'admin',
              scope: badScope,
            ),
            throwsArgumentError,
          );
          await expectLater(
            () => storage.assignRole(
              userId: 'alice',
              roleName: 'admin',
              scope: badScope,
            ),
            throwsArgumentError,
          );
          await expectLater(
            () => storage.unassignRole(
              userId: 'alice',
              roleName: 'admin',
              scope: badScope,
            ),
            throwsArgumentError,
          );
        }
      },
    );

    test('rejects empty/whitespace/control-char userId and roleName', () async {
      for (final bad in ['', '   ', 'user\nname', 'user\rname', 'user\x00']) {
        await expectLater(
          () => manager.assignRoleToUser(userId: bad, roleName: 'admin'),
          throwsArgumentError,
        );
        await expectLater(
          () => manager.assignRoleToUser(userId: 'alice', roleName: bad),
          throwsArgumentError,
        );
        await expectLater(
          () => storage.assignRole(userId: bad, roleName: 'admin'),
          throwsArgumentError,
        );
        await expectLater(
          () => storage.assignRole(userId: 'alice', roleName: bad),
          throwsArgumentError,
        );
        await expectLater(
          () => manager.unassignAllRolesForUser(bad),
          throwsArgumentError,
        );
      }
    });
  });

  group('Inactive role filtering and adapter assignment parity', () {
    test('getUserAssignments excludes inactive roles by default', () async {
      await manager.assignRoleToUser(userId: 'alice', roleName: 'admin');
      await manager.assignRoleToUser(
        userId: 'alice',
        roleName: 'editor',
        scope: 'doc:1',
      );
      await manager.deactivateRole('admin');

      final activeOnly = await manager.getUserAssignments('alice');
      expect(activeOnly, hasLength(1));
      expect(activeOnly.single.roleName, 'editor');

      final all = await manager.getUserAssignments(
        'alice',
        includeInactive: true,
      );
      expect(all, hasLength(2));
    });

    test(
      'rejects assigning nonexistent or inactive roles consistently on manager and adapter',
      () async {
        await manager.createRole(
          name: 'retired',
          displayName: 'Retired',
          description: 'Old role',
          isActive: false,
        );

        await expectLater(
          () => storage.assignRole(userId: 'alice', roleName: 'missing'),
          throwsA(isA<RoleDoesNotExistException>()),
        );
        await expectLater(
          () => manager.assignRoleToUser(userId: 'alice', roleName: 'retired'),
          throwsA(isA<RoleInactiveException>()),
        );
        await expectLater(
          () => storage.assignRole(userId: 'alice', roleName: 'retired'),
          throwsA(isA<RoleInactiveException>()),
        );

        // Explicit opt-in succeeds.
        await manager.assignRoleToUser(
          userId: 'alice',
          roleName: 'retired',
          allowInactive: true,
        );
        expect(await manager.getUserAssignments('alice'), isEmpty);
        expect(
          await manager.getUserAssignments('alice', includeInactive: true),
          hasLength(1),
        );
      },
    );
  });
}
