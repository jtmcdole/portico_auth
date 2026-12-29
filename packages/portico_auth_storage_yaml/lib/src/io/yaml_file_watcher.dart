import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:logging/logging.dart';
import 'package:meta/meta.dart';
import 'package:path/path.dart' as p;
import 'package:yaml/yaml.dart';

/// A watcher that monitors a YAML file for changes and notifies a callback.
///
/// It uses a content hash to ensure that notifications are only sent
/// when the content actually changes, avoiding redundant updates.
class YamlFileWatcher {
  static final _log = Logger('portico_auth.storage.yaml');

  /// The file being watched.
  final File file;

  /// The callback to invoke when the file content changes.
  final void Function(String content) onChange;

  final Future<void> Function(Future<void> Function() task)? _serializeIo;
  Future<void> _localCheckChain = Future<void>.value();

  StreamSubscription<FileSystemEvent>? _subscription;
  String? _lastHash;
  bool _isWatching = false;

  /// Creates a [YamlFileWatcher] for the given [file].
  ///
  /// An optional [serializeIo] hook may be supplied by coordinators (such as
  /// `AuthYamlIoHandler`) to serialize file checks alongside disk writes.
  YamlFileWatcher(
    this.file, {
    required this.onChange,
    Future<void> Function(Future<void> Function() task)? serializeIo,
  }) : _serializeIo = serializeIo;

  /// Starts watching the file.
  ///
  /// This will create the parent directory if it doesn't exist,
  /// perform an initial content check, and then start a file system
  /// watcher on the parent directory.
  Future<void> start() async {
    final parent = file.parent;
    if (!await parent.exists()) {
      await parent.create(recursive: true);
    }

    _isWatching = true;

    // Initial check
    await _check();
    await _watch(parent);
  }

  Future<void> _watch(Directory parent) async {
    if (!_isWatching) return;

    // If the directory does not exist, we cannot watch it.
    if (!parent.existsSync()) {
      _log.warning('Parent directory does not exist. Watcher stopped.');
      _isWatching = false;
      return;
    }

    try {
      _subscription = parent.watch().listen(
        (event) {
          if (_matchesTargetEvent(event)) {
            unawaited(_scheduleCheck());
          }
        },
        onError: (Object e) async {
          _log.warning(
            'Directory watcher error (${e.runtimeType}). Watcher stopped.',
          );

          await _subscription?.cancel();
          _subscription = null;
          _isWatching = false;
        },
      );
    } catch (e) {
      _log.warning(
        'Failed to start directory watcher (${e.runtimeType}). Watcher stopped.',
      );
      await _subscription?.cancel();
      _subscription = null;
      _isWatching = false;
    }
  }

  bool _matchesTargetEvent(FileSystemEvent event) {
    return matchesTargetPaths(
      event.path,
      destination: event is FileSystemMoveEvent ? event.destination : null,
    );
  }

  /// Returns `true` if [eventPath] or an atomic move [destination] targets
  /// [file].
  @visibleForTesting
  bool matchesTargetPaths(String eventPath, {String? destination}) {
    final targetPath = p.canonicalize(file.path);
    if (p.canonicalize(eventPath) == targetPath) {
      return true;
    }
    if (destination != null && p.canonicalize(destination) == targetPath) {
      return true;
    }
    return false;
  }

  Future<void> _scheduleCheck() {
    final serializer = _serializeIo;
    if (serializer != null) {
      return serializer(_check);
    }
    final previous = _localCheckChain;
    final completer = Completer<void>();
    _localCheckChain = completer.future;

    Future<void> run() async {
      await previous;
      try {
        await _check();
      } finally {
        completer.complete();
      }
    }

    return run();
  }

  /// Performs a single serialized content check against [file].
  @internal
  Future<void> checkNow() => _check();

  Future<void> _check() async {
    if (!_isWatching) return;
    if (!await file.exists()) return;

    try {
      final content = await file.readAsString();

      final currentHash = _hashContent(content);
      if (currentHash != _lastHash) {
        _lastHash = currentHash;
        onChange(content);
      }
    } on YamlException catch (e) {
      // Log only error message and position; never log span text or secrets.
      final start = e.span?.start;
      final location = start != null
          ? ' (line ${start.line + 1}, col ${start.column + 1})'
          : '';
      _log.warning(
        'Error parsing watched YAML file ${file.path}$location: ${e.message}',
      );
    } on FormatException catch (e) {
      // Log only the message; never log e.source excerpts.
      _log.warning('Error parsing watched file ${file.path}: ${e.message}');
    } on FileSystemException catch (e) {
      _log.warning('Error reading watched file ${file.path}: ${e.message}');
    } on Object catch (e) {
      // Log or handle error (as per spec: maintain state)
      _log.warning('Error reading watched file ${file.path}: ${e.runtimeType}');
    }
  }

  /// Stops watching the file and cancels the subscription.
  Future<void> stop() async {
    _isWatching = false;
    await _subscription?.cancel();
    _subscription = null;
    await _localCheckChain;
  }

  /// Manually notifies the watcher of a known content update to avoid reloading.
  void notifyKnownContent(String content) {
    _lastHash = _hashContent(content);
  }

  static String _hashContent(String content) =>
      '${sha256.convert(utf8.encode(content))}';
}
