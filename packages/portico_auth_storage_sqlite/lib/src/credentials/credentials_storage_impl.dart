import 'package:portico_auth_credentials/portico_auth_credentials.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

import '../sqlite_utils.dart';

const _credentialsTableMarker = '%CREDENTIALS%';

const _credentialsSchema =
    '''
CREATE TABLE IF NOT EXISTS "$_credentialsTableMarker" (
    user_id TEXT PRIMARY KEY,
    salt TEXT,
    hash TEXT,
    creation_time TEXT
) WITHOUT ROWID
''';

/// An adapter for [AuthCredentialsStorageAdapter] using a SQLite backend.
///
/// Remember to await the [initialize] call to ensure the table is created.
class AuthCredentialsSqlite implements AuthCredentialsStorageAdapter {
  /// The SQLite database connection.
  final Database database;

  /// The name of the table used for credentials.
  final String tableName;

  /// Creates a new [AuthCredentialsSqlite].
  AuthCredentialsSqlite(this.database, {this.tableName = 'Credentials'}) {
    validateSqliteIdentifier(tableName, 'tableName');
  }

  /// Must be called to initialize the table.
  Future<void> initialize() {
    return runSqliteOperation(
      'initialize',
      () => database.execute(
        _credentialsSchema.replaceFirst(_credentialsTableMarker, tableName),
      ),
    );
  }

  /// Deletes the user with the given [userId].
  ///
  /// Throws [UserDoesNotExistException] if the user is not found.
  @override
  Future<void> deleteUser(String userId) async {
    final count = await runSqliteOperation(
      'deleteUser',
      () => database.rawDelete('DELETE FROM "$tableName" WHERE user_id = ?', [
        userId,
      ]),
    );
    if (count == 0) {
      throw UserDoesNotExistException(userId);
    }
  }

  /// Creates a new user with the given [userId], [salt], and [hash].
  /// [creationTime] is when the user was first registered.
  ///
  /// Throws [UserAlreadyExistsException] if a user with the same userId exists.
  @override
  Future<void> createUser({
    required String userId,
    required String salt,
    required String hash,
    required DateTime creationTime,
  }) async {
    await runSqliteOperation(
      'createUser',
      () => database.rawInsert(
        'INSERT INTO "$tableName" (user_id, salt, hash, creation_time) '
        'VALUES (?, ?, ?, ?)',
        [userId, salt, hash, creationTime.toUtc().toIso8601String()],
      ),
      mapError: (e) => e.isUniqueConstraintError()
          ? UserAlreadyExistsException(userId)
          : null,
    );
  }

  /// Updates the password for the user with the given [userId].
  ///
  /// Throws [UserDoesNotExistException] if the user is not found.
  @override
  Future<void> updatePassword({
    required String userId,
    required String salt,
    required String hash,
  }) async {
    final count = await runSqliteOperation(
      'updatePassword',
      () => database.rawUpdate(
        'UPDATE "$tableName" SET salt = ?, hash = ? WHERE user_id = ?',
        [salt, hash, userId],
      ),
    );
    if (count == 0) {
      throw UserDoesNotExistException(userId);
    }
  }

  /// Retrieves the password hash and salt for the user with the given [userId].
  /// Throws [UserDoesNotExistException] if user not found.
  @override
  Future<CredentialHash> getPasswordHash(String userId) async {
    final results = await runSqliteOperation(
      'getPasswordHash',
      () => database.rawQuery(
        'SELECT hash, salt FROM "$tableName" WHERE user_id = ?',
        [userId],
      ),
    );

    if (results.isEmpty) {
      throw UserDoesNotExistException(userId);
    }

    final row = results.first;
    return (hash: row['hash'] as String, salt: row['salt'] as String);
  }
}
