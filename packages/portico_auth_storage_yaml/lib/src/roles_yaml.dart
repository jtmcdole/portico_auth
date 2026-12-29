import 'dart:async';
import 'dart:collection';

import 'package:json_annotation/json_annotation.dart';
import 'package:portico_auth_roles/portico_auth_roles.dart';
import 'package:yaml/yaml.dart';
import 'package:yaml_edit/yaml_edit.dart';

import 'extensions.dart';

part 'roles_yaml.g.dart';

/// An adapter for [AuthRolesStorageAdapter] using a YAML backend.
class AuthRolesYaml implements AuthRolesStorageAdapter {
  /// Callback when the YAML content is updated.
  FutureOr<void> Function(String yaml) onYamlUpdate = (_) {};

  final _roles = <String, Role>{};
  final _assignments = <(String, String, String?), RoleAssignment>{};

  /// Exposes roles for inspection.
  Map<String, Role> get roles => UnmodifiableMapView(_roles);

  /// Exposes assignments for inspection.
  List<RoleAssignment> get assignments =>
      UnmodifiableListView(_assignments.values);

  /// Creates a new [AuthRolesYaml].
  AuthRolesYaml({String? yaml}) {
    if (yaml != null) {
      update(yaml);
    }
  }

  /// Forcibly update the in memory storage based on external factors.
  void update(String yaml) {
    final docs = loadYamlDocuments(yaml);
    for (final doc in docs) {
      final contents = doc.contents;
      if (contents is YamlMap) {
        if (contents['kind'] == 'roles') {
          final rolesDoc = RolesDoc.fromJson(contents.asMap);
          final nextRoles = <String, Role>{
            for (final role in rolesDoc.roles) role.name: role,
          };
          final nextAssignments = <(String, String, String?), RoleAssignment>{
            for (final assignment in rolesDoc.assignments)
              (assignment.userId, assignment.roleName, assignment.scope):
                  assignment,
          };
          _roles
            ..clear()
            ..addAll(nextRoles);
          _assignments
            ..clear()
            ..addAll(nextAssignments);
          break;
        }
      }
    }
  }

  /// Creates a new role in YAML storage.
  ///
  /// Throws [RoleAlreadyExistsException] if a role with the same name exists.
  @override
  Future<void> createRole(Role role) async {
    validateRoleIdentifier(role.name, 'role.name');
    if (_roles.containsKey(role.name)) {
      throw RoleAlreadyExistsException(role.name);
    }
    _roles[role.name] = role;
    await _save();
  }

  /// Updates an existing role in YAML storage.
  ///
  /// Throws [RoleDoesNotExistException] if the role is not found.
  @override
  Future<void> updateRole(Role role) async {
    validateRoleIdentifier(role.name, 'role.name');
    if (!_roles.containsKey(role.name)) {
      throw RoleDoesNotExistException(role.name);
    }
    _roles[role.name] = role;
    await _save();
  }

  /// Retrieves a role by name from YAML storage.
  @override
  Future<Role?> getRole(String name) async {
    return _roles[name];
  }

  /// Lists all roles from YAML storage.
  @override
  Future<List<Role>> listRoles({bool includeInactive = false}) async {
    if (includeInactive) {
      return _roles.values.toList();
    }
    return _roles.values.where((r) => r.isActive).toList();
  }

  /// Assigns a role to a user in YAML storage.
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

    final role = _roles[roleName];
    if (role == null) {
      throw RoleDoesNotExistException(roleName);
    }
    if (!role.isActive && !allowInactive) {
      throw RoleInactiveException(roleName);
    }

    _assignments[(userId, roleName, scope)] = RoleAssignment(
      userId: userId,
      roleName: roleName,
      scope: scope,
    );
    await _save();
  }

  /// Unassigns a role from a user in YAML storage.
  @override
  Future<void> unassignRole({
    required String userId,
    required String roleName,
    String? scope,
  }) async {
    validateRoleIdentifier(userId, 'userId');
    validateRoleIdentifier(roleName, 'roleName');
    validateRoleScope(scope);

    _assignments.remove((userId, roleName, scope));
    await _save();
  }

  /// Unassigns all roles from the user with the given [userId] in YAML storage.
  @override
  Future<void> unassignAllRolesForUser(String userId) async {
    validateRoleIdentifier(userId, 'userId');
    final before = _assignments.length;
    _assignments.removeWhere((key, _) => key.$1 == userId);
    if (_assignments.length != before) {
      await _save();
    }
  }

  /// Retrieves all active roles for a user from YAML storage.
  @override
  Future<List<Role>> getUserRoles(String userId) async {
    // Get all active assignments for the user
    final userAssignments = await getUserAssignments(userId);
    final roleNames = {for (final a in userAssignments) a.roleName};

    // Return active role definitions
    return [
      for (final role in _roles.values)
        if (roleNames.contains(role.name) && role.isActive) role,
    ];
  }

  /// Retrieves all role assignments for a user from YAML storage.
  @override
  Future<List<RoleAssignment>> getUserAssignments(
    String userId, {
    bool includeInactive = false,
  }) async {
    return [
      for (final assignment in _assignments.values)
        if (assignment.userId == userId &&
            (includeInactive ||
                (_roles[assignment.roleName]?.isActive ?? false)))
          assignment,
    ];
  }

  Future<void> _save() async {
    final rolesYaml = [for (final role in _roles.values) role.toJson()];
    final assignmentsYaml = [
      for (final assignment in _assignments.values) assignment.toJson(),
    ];

    final yaml = YamlEditor('')
      ..update([], {
        'kind': 'roles',
        'roles': rolesYaml,
        'assignments': assignmentsYaml,
      });
    await onYamlUpdate('$yaml');
  }
}

/// Represents the top-level structure of a roles YAML document.
@JsonSerializable(fieldRename: FieldRename.snake, includeIfNull: false)
class RolesDoc {
  /// The document kind (should be 'roles').
  final String kind;

  /// The list of role definitions.
  @JsonKey(defaultValue: [])
  final List<Role> roles;

  /// The list of role assignments.
  @JsonKey(defaultValue: [])
  final List<RoleAssignment> assignments;

  /// Creates a new [RolesDoc].
  const RolesDoc({
    required this.kind,
    required this.roles,
    required this.assignments,
  });

  /// Creates a [RolesDoc] from a JSON map.
  factory RolesDoc.fromJson(Map<String, dynamic> json) =>
      _$RolesDocFromJson(json);

  /// Converts this [RolesDoc] to a JSON map.
  Map<String, dynamic> toJson() => _$RolesDocToJson(this);
}
