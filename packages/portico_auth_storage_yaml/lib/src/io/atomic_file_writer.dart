import 'dart:io';
import 'dart:math';

import 'package:meta/meta.dart';

/// A utility for writing files atomically.
///
/// This class ensures that content is written to a temporary file first
/// and then renamed to the target file. This prevents file corruption
/// if a failure occurs during the write process.
class AtomicFileWriter {
  /// The target file to write to.
  final File file;

  final Random _random;

  /// Creates an [AtomicFileWriter] for the given [file].
  ///
  /// Uses [Random.secure] by default to generate high-entropy temporary file
  /// names.
  AtomicFileWriter(this.file, {@visibleForTesting Random? random})
    : _random = random ?? Random.secure();

  /// Writes the given [contents] to the target [file] atomically.
  ///
  /// The content is first written to a temporary file and then renamed to
  /// the target file. This ensures that the target file is either fully
  /// updated or remains unchanged if a failure occurs during the write process.
  ///
  /// On POSIX platforms, restrictive `0600` permissions are applied to the
  /// temporary file before writing secret content so atomic renames never
  /// widen file permissions to world-readable defaults.
  Future<void> writeString(String contents) async {
    // Generate a high-entropy temporary file that we create exclusively first.
    final tempFile = File('${file.path}.${generateTempSuffix()}.tmp');
    try {
      await tempFile.create(exclusive: true);
      if (!Platform.isWindows) {
        final chmod = await Process.run('chmod', ['600', tempFile.path]);
        if (chmod.exitCode != 0) {
          throw FileSystemException(
            'Failed to set 0600 permissions on temporary file',
            tempFile.path,
          );
        }
      }
      await tempFile.writeAsString(contents, flush: true);
      await tempFile.rename(file.path);
    } catch (_) {
      // Cleanup temp file if it exists without masking the original error.
      try {
        if (await tempFile.exists()) {
          await tempFile.delete();
        }
      } catch (_) {
        // Best-effort cleanup only.
      }
      rethrow;
    }
  }

  /// Generates a hex suffix from [byteLength] random bytes (default 16 bytes /
  /// 32 hex characters).
  @visibleForTesting
  String generateTempSuffix([int byteLength = 16]) {
    final buffer = StringBuffer();
    for (var i = 0; i < byteLength; i++) {
      buffer.write(_random.nextInt(256).toRadixString(16).padLeft(2, '0'));
    }
    return buffer.toString();
  }

  static final _chars =
      ('AaBbCcDdEeFfGgHhIiJjKkLlMmNnOoPpQqRrSsTtUuVvWwXxYyZz${'1234567890' * 5}')
          .split('');

  @visibleForTesting
  String generateRandomString(int len) => [
    for (int i = 0; i < len; i++) _chars[_random.nextInt(_chars.length)],
  ].join();
}
