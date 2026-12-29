import 'role.dart';
import 'role_assignment.dart';
import 'role_exceptions.dart';

/// Interface for auth roles storage.
abstract interface class AuthRolesStorageAdapter {
  /// Creates a new role.
  Future<void> createRole(Role role);

  /// Updates an existing role (e.g., description, displayName, isActive).
  Future<void> updateRole(Role role);

  /// Retrieves a role by its unique [name].
  Future<Role?> getRole(String name);

  /// Lists all roles. If [includeInactive] is false, only active roles are returned.
  Future<List<Role>> listRoles({bool includeInactive = false});

  /// Assigns a role to a user, optionally scoped to a specific resource.
  ///
  /// Throws [RoleDoesNotExistException] if [roleName] does not exist.
  /// Throws [RoleInactiveException] if the role is inactive and
  /// [allowInactive] is `false`.
  Future<void> assignRole({
    required String userId,
    required String roleName,
    String? scope,
    bool allowInactive = false,
  });

  /// Unassigns a role from a user.
  Future<void> unassignRole({
    required String userId,
    required String roleName,
    String? scope,
  });

  /// Unassigns all roles from the user with the given [userId].
  ///
  /// Succeeds without error if the user has no role assignments.
  Future<void> unassignAllRolesForUser(String userId);

  /// Retrieves all active roles assigned to a user.
  /// Note: This returns the unique roles definitions.
  Future<List<Role>> getUserRoles(String userId);

  /// Retrieves all role assignments for a user.
  ///
  /// If [includeInactive] is `false` (the default), assignments whose role is
  /// inactive are excluded.
  Future<List<RoleAssignment>> getUserAssignments(
    String userId, {
    bool includeInactive = false,
  });
}
