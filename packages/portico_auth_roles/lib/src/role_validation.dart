final _controlCharRegex = RegExp(r'[\x00-\x1F\x7F-\x9F]');

/// Validates a non-empty role or user identifier at manager and adapter boundaries.
///
/// Rejects empty/whitespace-only strings and ASCII/Unicode control characters.
void validateRoleIdentifier(String value, String paramName) {
  if (value.trim().isEmpty) {
    throw ArgumentError.value(
      value,
      paramName,
      '$paramName must not be empty or whitespace-only',
    );
  }
  if (_controlCharRegex.hasMatch(value)) {
    throw ArgumentError.value(
      value,
      paramName,
      '$paramName must not contain control characters',
    );
  }
}

/// Validates an optional role assignment [scope].
///
/// `null` indicates a global (unscoped) role assignment. Non-null scopes must
/// be non-empty, non-whitespace, and free of control characters.
void validateRoleScope(String? scope) {
  if (scope == null) return;
  if (scope.trim().isEmpty) {
    throw ArgumentError.value(
      scope,
      'scope',
      'scope must be null (global) or non-empty',
    );
  }
  if (_controlCharRegex.hasMatch(scope)) {
    throw ArgumentError.value(
      scope,
      'scope',
      'scope must not contain control characters',
    );
  }
}
