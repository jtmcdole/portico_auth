import 'package:sqflite_common_ffi/sqflite_ffi.dart';

final _validSqliteIdentifier = RegExp(r'^[A-Za-z_][A-Za-z0-9_]*$');

/// A sanitized SQLite storage exception that never includes raw SQL text or
/// bound parameter values (such as password salts, password hashes, or tokens).
class SqliteStorageException implements Exception {
  /// Short operation name describing where the failure occurred.
  final String operation;

  /// Optional SQLite result/error code reported by the database driver.
  final int? resultCode;

  /// Creates a new [SqliteStorageException].
  const SqliteStorageException(this.operation, {this.resultCode});

  @override
  String toString() => resultCode != null
      ? 'SqliteStorageException($operation, code: $resultCode)'
      : 'SqliteStorageException($operation)';
}

/// Validates that [identifier] is a safe SQLite table identifier matching
/// `^[A-Za-z_][A-Za-z0-9_]*$`.
String validateSqliteIdentifier(String identifier, String paramName) {
  if (!_validSqliteIdentifier.hasMatch(identifier)) {
    throw ArgumentError.value(
      identifier,
      paramName,
      'SQLite table identifier must match ^[A-Za-z_][A-Za-z0-9_]*\$',
    );
  }
  return identifier;
}

/// Returns `true` when [exception] represents a SQLite foreign-key constraint
/// violation (`SQLITE_CONSTRAINT_FOREIGNKEY`, extended code 787).
bool isSqliteForeignKeyError(DatabaseException exception) {
  final code = exception.getResultCode();
  if (code == 787) return true;
  return exception.toString().contains('FOREIGN KEY constraint failed');
}

/// Executes a SQLite [action] and converts any uncaught [DatabaseException]
/// into a domain exception (via [mapError]) or a sanitized
/// [SqliteStorageException] that omits bound SQL arguments.
Future<T> runSqliteOperation<T>(
  String operation,
  Future<T> Function() action, {
  Exception? Function(DatabaseException exception)? mapError,
}) async {
  try {
    return await action();
  } on DatabaseException catch (e) {
    final mapped = mapError?.call(e);
    if (mapped != null) throw mapped;
    throw SqliteStorageException(operation, resultCode: e.getResultCode());
  }
}
