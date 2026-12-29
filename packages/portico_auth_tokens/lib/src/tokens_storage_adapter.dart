/// Outcome of an atomic refresh-token counter rotation check-and-increment.
enum RefreshRotationResult {
  /// The stored counter matched the expected value and was updated atomically.
  rotated,

  /// No active refresh token record exists for the `(serial, userId)` pair.
  missing,

  /// A record exists for `(serial, userId)`, but its stored counter differed
  /// from the expected counter (indicating a potential replay).
  counterMismatch,
}

/// Provides access to storage for authentication tokens.
abstract interface class AuthTokensStorageAdapter {
  /// Deletes the refresh token for the given [serial] and [userId] so that
  /// it cannot be used again for authentication.
  Future<void> invalidateRefreshToken({
    required String serial,
    required String userId,
  });

  /// Deletes all refresh tokens for the given [userId] and returns their serials.
  Future<List<String>> invalidateAllRefreshTokens({required String userId});

  /// Record a new refresh token for authenticating the [userId].
  Future<void> recordRefreshToken({
    required String serial,
    required String userId,
    required DateTime initial,
    required DateTime lastUpdate,
    required num counter,
    required String name,
  });

  /// Get the refresh counters for the [serial] and [userId], of which there
  /// should be either 1 or none.
  Future<List<num>> getRefreshTokenCounter({
    required String serial,
    required String userId,
  });

  /// Record the new counter for [serial] and [userId].
  ///
  /// Throws `RefreshTokenInvalid` if no matching record exists.
  Future<void> updateRefreshTokenCounter({
    required String serial,
    required String userId,
    required DateTime lastUpdate,
    required num counter,
  });

  /// Atomically compares the stored counter for ([serial], [userId]) against
  /// [expectedCounter] and, if equal, updates it to [newCounter] and
  /// [lastUpdate].
  Future<RefreshRotationResult> compareAndIncrementRefreshTokenCounter({
    required String serial,
    required String userId,
    required num expectedCounter,
    required num newCounter,
    required DateTime lastUpdate,
  });

  /// Deletes refresh token records whose `lastUpdate` timestamp is older than
  /// [cutoff] and returns the number of records removed.
  Future<int> pruneExpiredRefreshTokens(DateTime cutoff);
}
