import 'role.dart';
import 'role_assignment.dart';
import 'role_exceptions.dart';
import 'role_validation.dart';
import 'roles_storage_adapter.dart';

/// Business logic for managing roles and assignments.
class AuthRoleManager {
  final AuthRolesStorageAdapter storage;

  AuthRoleManager(this.storage);

  /// Creates a new role.
  Future<Role> createRole({
    required String name,
    required String displayName,
    required String description,
    bool isActive = true,
  }) async {
    validateRoleIdentifier(name, 'name');
    final role = Role(
      name: name,
      displayName: displayName,
      description: description,
      isActive: isActive,
    );
    await storage.createRole(role);
    return role;
  }

  /// Updates role metadata.
  Future<Role> updateRoleMetadata({
    required String name,
    required String displayName,
    required String description,
  }) async {
    validateRoleIdentifier(name, 'name');
    final existing = await storage.getRole(name);
    if (existing == null) {
      throw RoleDoesNotExistException(name);
    }
    final updated = Role(
      name: name,
      displayName: displayName,
      description: description,
      isActive: existing.isActive,
    );
    await storage.updateRole(updated);
    return updated;
  }

  /// Deactivates a role (soft delete).
  Future<Role> deactivateRole(String name) async {
    validateRoleIdentifier(name, 'name');
    final existing = await storage.getRole(name);
    if (existing == null) {
      throw RoleDoesNotExistException(name);
    }
    final updated = Role(
      name: name,
      displayName: existing.displayName,
      description: existing.description,
      isActive: false,
    );
    await storage.updateRole(updated);
    return updated;
  }

  /// Activates a role.
  Future<Role> activateRole(String name) async {
    validateRoleIdentifier(name, 'name');
    final existing = await storage.getRole(name);
    if (existing == null) {
      throw RoleDoesNotExistException(name);
    }
    final updated = Role(
      name: name,
      displayName: existing.displayName,
      description: existing.description,
      isActive: true,
    );
    await storage.updateRole(updated);
    return updated;
  }

  /// Retrieves a role by name.
  Future<Role?> getRole(String name) async {
    return storage.getRole(name);
  }

  /// Lists all roles.
  Future<List<Role>> listRoles({bool includeInactive = false}) async {
    return storage.listRoles(includeInactive: includeInactive);
  }

  /// Assigns a role to a user, optionally scoped to a resource.
  ///
  /// Throws [RoleDoesNotExistException] if [roleName] does not exist.
  /// Throws [RoleInactiveException] if the role is inactive and
  /// [allowInactive] is `false`.
  Future<void> assignRoleToUser({
    required String userId,
    required String roleName,
    String? scope,
    bool allowInactive = false,
  }) async {
    validateRoleIdentifier(userId, 'userId');
    validateRoleIdentifier(roleName, 'roleName');
    validateRoleScope(scope);

    final role = await storage.getRole(roleName);
    if (role == null) {
      throw RoleDoesNotExistException(roleName);
    }
    if (!role.isActive && !allowInactive) {
      throw RoleInactiveException(roleName);
    }
    await storage.assignRole(
      userId: userId,
      roleName: roleName,
      scope: scope,
      allowInactive: allowInactive,
    );
  }

  /// Unassigns a role from a user.
  Future<void> unassignRoleFromUser({
    required String userId,
    required String roleName,
    String? scope,
  }) async {
    validateRoleIdentifier(userId, 'userId');
    validateRoleIdentifier(roleName, 'roleName');
    validateRoleScope(scope);

    await storage.unassignRole(
      userId: userId,
      roleName: roleName,
      scope: scope,
    );
  }

  /// Unassigns all roles from the user with the given [userId].
  ///
  /// Succeeds without error if the user has no role assignments.
  Future<void> unassignAllRolesForUser(String userId) async {
    validateRoleIdentifier(userId, 'userId');
    await storage.unassignAllRolesForUser(userId);
  }

  /// Retrieves all active roles for a user.
  /// Returns the role definitions, not the assignments.
  Future<List<Role>> getUserRoles(String userId) async {
    return storage.getUserRoles(userId);
  }

  /// Retrieves all role assignments for a user.
  ///
  /// If [includeInactive] is `false` (the default), assignments whose role is
  /// inactive are excluded.
  Future<List<RoleAssignment>> getUserAssignments(
    String userId, {
    bool includeInactive = false,
  }) async {
    return storage.getUserAssignments(userId, includeInactive: includeInactive);
  }
}
