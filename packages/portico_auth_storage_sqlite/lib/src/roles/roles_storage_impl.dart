import 'package:portico_auth_roles/portico_auth_roles.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

import '../sqlite_utils.dart';

const _rolesTableMarker = '%ROLES%';
const _assignmentsTableMarker = '%ASSIGNMENTS%';

const _rolesSchema =
    '''
CREATE TABLE IF NOT EXISTS "$_rolesTableMarker" (
    name TEXT PRIMARY KEY,
    display_name TEXT,
    description TEXT,
    is_active INTEGER DEFAULT 1
) WITHOUT ROWID
''';

const _assignmentsSchema =
    '''
CREATE TABLE IF NOT EXISTS "$_assignmentsTableMarker" (
    user_id TEXT,
    role_name TEXT,
    scope TEXT,
    PRIMARY KEY (user_id, role_name, scope),
    FOREIGN KEY (role_name) REFERENCES "$_rolesTableMarker" (name)
) WITHOUT ROWID
''';

/// An adapter for [AuthRolesStorageAdapter] using a SQLite backend.
class AuthRolesSqlite implements AuthRolesStorageAdapter {
  /// The SQLite database connection.
  final Database database;

  /// The name of the table used for roles.
  final String rolesTableName;

  /// The name of the table used for role assignments.
  final String assignmentsTableName;

  /// Creates a new [AuthRolesSqlite].
  AuthRolesSqlite(
    this.database, {
    this.rolesTableName = 'Roles',
    this.assignmentsTableName = 'RoleAssignments',
  }) {
    validateSqliteIdentifier(rolesTableName, 'rolesTableName');
    validateSqliteIdentifier(assignmentsTableName, 'assignmentsTableName');
  }

  /// Must be called to initialize the tables.
  Future<void> initialize() async {
    await runSqliteOperation('initialize', () async {
      await database.execute('PRAGMA foreign_keys = ON');
      await database.execute(
        _rolesSchema.replaceFirst(_rolesTableMarker, rolesTableName),
      );
      await database.execute(
        _assignmentsSchema
            .replaceFirst(_assignmentsTableMarker, assignmentsTableName)
            .replaceFirst(_rolesTableMarker, rolesTableName),
      );
    });
  }

  /// Creates a new role in SQLite.
  ///
  /// Throws [RoleAlreadyExistsException] if a role with the same name exists.
  @override
  Future<void> createRole(Role role) async {
    validateRoleIdentifier(role.name, 'role.name');
    await runSqliteOperation(
      'createRole',
      () => database.rawInsert(
        'INSERT INTO "$rolesTableName" '
        '(name, display_name, description, is_active) VALUES (?, ?, ?, ?)',
        [role.name, role.displayName, role.description, role.isActive ? 1 : 0],
      ),
      mapError: (e) => e.isUniqueConstraintError()
          ? RoleAlreadyExistsException(role.name)
          : null,
    );
  }

  /// Updates an existing role in SQLite.
  ///
  /// Throws [RoleDoesNotExistException] if the role is not found.
  @override
  Future<void> updateRole(Role role) async {
    validateRoleIdentifier(role.name, 'role.name');
    final count = await runSqliteOperation(
      'updateRole',
      () => database.rawUpdate(
        'UPDATE "$rolesTableName" '
        'SET display_name = ?, description = ?, is_active = ? '
        'WHERE name = ?',
        [role.displayName, role.description, role.isActive ? 1 : 0, role.name],
      ),
    );
    if (count == 0) {
      throw RoleDoesNotExistException(role.name);
    }
  }

  /// Retrieves a role by name from SQLite.
  @override
  Future<Role?> getRole(String name) async {
    final results = await runSqliteOperation(
      'getRole',
      () => database.rawQuery(
        'SELECT name, display_name, description, is_active '
        'FROM "$rolesTableName" WHERE name = ?',
        [name],
      ),
    );
    if (results.isEmpty) return null;
    return _mapToRole(results.first);
  }

  /// Lists all roles from SQLite.
  @override
  Future<List<Role>> listRoles({bool includeInactive = false}) async {
    final results = await runSqliteOperation(
      'listRoles',
      () => database.rawQuery(
        includeInactive
            ? 'SELECT name, display_name, description, is_active '
                  'FROM "$rolesTableName"'
            : 'SELECT name, display_name, description, is_active '
                  'FROM "$rolesTableName" WHERE is_active = 1',
      ),
    );
    return [for (final row in results) _mapToRole(row)];
  }

  /// Assigns a role to a user in SQLite.
  @override
  Future<void> assignRole({
    required String userId,
    required String roleName,
    String? scope,
    bool allowInactive = false,
  }) async {
    validateRoleIdentifier(userId, 'userId');
    validateRoleIdentifier(roleName, 'roleName');
    validateRoleScope(scope);

    // Note: SQLite allows multiple NULLs in a UNIQUE/PRIMARY KEY (it treats them as distinct).
    // To treat (user_id, role_name, NULL) as a single unique assignment, we use '' as placeholder.
    // Because validateRoleScope rejects empty/whitespace scopes, external callers cannot collide
    // with the internal '' sentinel.
    await runSqliteOperation(
      'assignRole',
      () => database.transaction((txn) async {
        final existing = await txn.rawQuery(
          'SELECT is_active FROM "$rolesTableName" WHERE name = ?',
          [roleName],
        );
        if (existing.isEmpty) {
          throw RoleDoesNotExistException(roleName);
        }
        final isActive = (existing.first['is_active'] as int) == 1;
        if (!isActive && !allowInactive) {
          throw RoleInactiveException(roleName);
        }

        await txn.rawInsert(
          'INSERT OR IGNORE INTO "$assignmentsTableName" '
          '(user_id, role_name, scope) VALUES (?, ?, ?)',
          [userId, roleName, scope ?? ''],
        );
      }),
      mapError: (e) => isSqliteForeignKeyError(e)
          ? RoleDoesNotExistException(roleName)
          : null,
    );
  }

  /// Unassigns a role from a user in SQLite.
  @override
  Future<void> unassignRole({
    required String userId,
    required String roleName,
    String? scope,
  }) async {
    validateRoleIdentifier(userId, 'userId');
    validateRoleIdentifier(roleName, 'roleName');
    validateRoleScope(scope);

    await runSqliteOperation(
      'unassignRole',
      () => database.rawDelete(
        'DELETE FROM "$assignmentsTableName" '
        'WHERE user_id = ? AND role_name = ? AND scope = ?',
        [userId, roleName, scope ?? ''],
      ),
    );
  }

  /// Unassigns all roles from the user with the given [userId] in SQLite.
  @override
  Future<void> unassignAllRolesForUser(String userId) async {
    validateRoleIdentifier(userId, 'userId');
    await runSqliteOperation(
      'unassignAllRolesForUser',
      () => database.rawDelete(
        'DELETE FROM "$assignmentsTableName" WHERE user_id = ?',
        [userId],
      ),
    );
  }

  /// Retrieves all active roles for a user from SQLite.
  @override
  Future<List<Role>> getUserRoles(String userId) async {
    // Joins Roles and Assignments to get active role definitions for a user.
    final results = await runSqliteOperation(
      'getUserRoles',
      () => database.rawQuery(
        '''
      SELECT DISTINCT r.* FROM "$rolesTableName" r
      JOIN "$assignmentsTableName" a ON r.name = a.role_name
      WHERE a.user_id = ? AND r.is_active = 1
    ''',
        [userId],
      ),
    );

    return [for (final row in results) _mapToRole(row)];
  }

  /// Retrieves all role assignments for a user from SQLite.
  @override
  Future<List<RoleAssignment>> getUserAssignments(
    String userId, {
    bool includeInactive = false,
  }) async {
    final results = await runSqliteOperation(
      'getUserAssignments',
      () => database.rawQuery(
        includeInactive
            ? 'SELECT user_id, role_name, scope '
                  'FROM "$assignmentsTableName" WHERE user_id = ?'
            : 'SELECT a.user_id, a.role_name, a.scope '
                  'FROM "$assignmentsTableName" a '
                  'JOIN "$rolesTableName" r ON r.name = a.role_name '
                  'WHERE a.user_id = ? AND r.is_active = 1',
        [userId],
      ),
    );
    return [
      for (final row in results)
        RoleAssignment(
          userId: row['user_id'] as String,
          roleName: row['role_name'] as String,
          scope: switch (row['scope'] as String) {
            '' => null,
            final value => value,
          },
        ),
    ];
  }

  Role _mapToRole(Map<String, dynamic> row) {
    return Role(
      name: row['name'] as String,
      displayName: row['display_name'] as String,
      description: row['description'] as String,
      isActive: (row['is_active'] as int) == 1,
    );
  }
}
