import 'package:portico_auth_tokens/portico_auth_tokens.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

import '../sqlite_utils.dart';

const _refreshTokenMarker = '%REFRESH_TOKENS%';

const _refreshTokens =
    '''
CREATE TABLE IF NOT EXISTS "$_refreshTokenMarker" (
    serial TEXT,
    user_id TEXT,
    name TEXT,
    initial_time TEXT,
    last_time TEXT,
    counter INTEGER,
    PRIMARY KEY (serial, user_id)
) WITHOUT ROWID
''';

/// An adapter for [AuthTokensStorageAdapter] using a SQLite backend.
///
/// Remember to await the [initialize] call to ensure the table is created.
class AuthTokensSqlite implements AuthTokensStorageAdapter {
  /// The SQLite database connection.
  final Database database;

  /// The name of the table used for refresh tokens.
  final String tableName;

  /// Creates a new [AuthTokensSqlite].
  AuthTokensSqlite(this.database, {this.tableName = 'RefreshTokens'}) {
    validateSqliteIdentifier(tableName, 'tableName');
  }

  /// Must be called to initialize the table.
  Future<void> initialize() {
    return runSqliteOperation(
      'initialize',
      () => database.execute(
        _refreshTokens.replaceFirst(_refreshTokenMarker, tableName),
      ),
    );
  }

  /// Deletes the refresh token for the given [serial] and [userId] so that
  /// it cannot be used again for authentication.
  @override
  Future<void> invalidateRefreshToken({
    required String serial,
    required String userId,
  }) async {
    await runSqliteOperation(
      'invalidateRefreshToken',
      () => database.rawDelete(
        'DELETE FROM "$tableName" WHERE serial = ? AND user_id = ?',
        [serial, userId],
      ),
    );
  }

  @override
  Future<List<String>> invalidateAllRefreshTokens({
    required String userId,
  }) async {
    return runSqliteOperation(
      'invalidateAllRefreshTokens',
      () => database.transaction((txn) async {
        final result = await txn.rawQuery(
          'SELECT serial FROM "$tableName" WHERE user_id = ?',
          [userId],
        );
        final serials = [for (final row in result) row['serial'] as String];
        if (serials.isNotEmpty) {
          await txn.rawDelete('DELETE FROM "$tableName" WHERE user_id = ?', [
            userId,
          ]);
        }
        return serials;
      }),
    );
  }

  /// Record a new refresh token for authenticating the [userId].
  @override
  Future<void> recordRefreshToken({
    required String serial,
    required String userId,
    required DateTime initial,
    required DateTime lastUpdate,
    required num counter,
    required String name,
  }) async {
    await runSqliteOperation(
      'recordRefreshToken',
      () => database.rawInsert(
        'INSERT OR REPLACE INTO "$tableName" '
        '(serial, user_id, name, initial_time, last_time, counter) '
        'VALUES (?, ?, ?, ?, ?, ?)',
        [
          serial,
          userId,
          name,
          initial.toUtc().toIso8601String(),
          lastUpdate.toUtc().toIso8601String(),
          counter,
        ],
      ),
    );
  }

  /// Get the refresh counters for the [serial] and [userId], of which there
  /// should be either 1 or none.
  @override
  Future<List<num>> getRefreshTokenCounter({
    required String serial,
    required String userId,
  }) async {
    final query = await runSqliteOperation(
      'getRefreshTokenCounter',
      () => database.rawQuery(
        'SELECT serial, user_id, counter FROM "$tableName" '
        'WHERE serial = ? AND user_id = ?',
        [serial, userId],
      ),
    );

    return [for (final report in query) report['counter'] as num];
  }

  /// Record the new counter for [serial] and [userId].
  @override
  Future<void> updateRefreshTokenCounter({
    required String serial,
    required String userId,
    required DateTime lastUpdate,
    required num counter,
  }) async {
    final updated = await runSqliteOperation(
      'updateRefreshTokenCounter',
      () => database.rawUpdate(
        'UPDATE "$tableName" SET last_time = ?, counter = ? '
        'WHERE serial = ? AND user_id = ?',
        [lastUpdate.toUtc().toIso8601String(), counter, serial, userId],
      ),
    );
    if (updated == 0) {
      throw const RefreshTokenInvalid('missing record');
    }
  }

  @override
  Future<RefreshRotationResult> compareAndIncrementRefreshTokenCounter({
    required String serial,
    required String userId,
    required num expectedCounter,
    required num newCounter,
    required DateTime lastUpdate,
  }) {
    return runSqliteOperation(
      'compareAndIncrementRefreshTokenCounter',
      () => database.transaction((txn) async {
        final updated = await txn.rawUpdate(
          'UPDATE "$tableName" SET last_time = ?, counter = ? '
          'WHERE serial = ? AND user_id = ? AND counter = ?',
          [
            lastUpdate.toUtc().toIso8601String(),
            newCounter,
            serial,
            userId,
            expectedCounter,
          ],
        );
        if (updated == 1) {
          return RefreshRotationResult.rotated;
        }
        final existing = await txn.rawQuery(
          'SELECT counter FROM "$tableName" WHERE serial = ? AND user_id = ?',
          [serial, userId],
        );
        return existing.isEmpty
            ? RefreshRotationResult.missing
            : RefreshRotationResult.counterMismatch;
      }),
    );
  }

  @override
  Future<int> pruneExpiredRefreshTokens(DateTime cutoff) {
    return runSqliteOperation(
      'pruneExpiredRefreshTokens',
      () => database.rawDelete(
        'DELETE FROM "$tableName" WHERE julianday(last_time) < julianday(?)',
        [cutoff.toUtc().toIso8601String()],
      ),
    );
  }
}
