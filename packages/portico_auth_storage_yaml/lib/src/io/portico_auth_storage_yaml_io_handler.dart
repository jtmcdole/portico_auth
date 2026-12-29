import 'dart:async';
import 'dart:io';

import 'atomic_file_writer.dart';
import 'yaml_file_watcher.dart';

/// A handler that manages the synchronization between an internal storage
/// instance and a YAML file on disk.
///
/// It uses an [AtomicFileWriter] to persist changes and a [YamlFileWatcher]
/// to react to external updates to the file.
class AuthYamlIoHandler<T> {
  /// The internal storage instance (e.g., `AuthTokensYaml`).
  final T internal;

  final AtomicFileWriter _writer;
  late final YamlFileWatcher _watcher;

  // Per-file FIFO queue serializing all disk writes and watcher checks.
  Future<void> _ioChain = Future<void>.value();
  int _pendingWrites = 0;
  bool _watcherCheckDeferred = false;

  /// Creates an [AuthYamlIoHandler].
  ///
  /// [internal] is the storage instance being managed.
  /// [file] is the target YAML file on disk.
  /// [onExternalUpdate] is called when the file is updated externally.
  /// [setOnYamlUpdate] is used to register the writer's update callback
  /// with the [internal] storage.
  AuthYamlIoHandler(
    this.internal,
    File file, {
    required void Function(String) onExternalUpdate,
    required void Function(FutureOr<void> Function(String)) setOnYamlUpdate,
  }) : _writer = AtomicFileWriter(file) {
    _watcher = YamlFileWatcher(
      file,
      onChange: onExternalUpdate,
      serializeIo: _runWatcherTask,
    );
    setOnYamlUpdate(_handleInternalUpdate);
  }

  Future<void> _handleInternalUpdate(String content) {
    _pendingWrites++;
    return _enqueueIo(() async {
      try {
        await _writer.writeString(content);
        // Update known content hash only after the atomic rename completes on disk.
        _watcher.notifyKnownContent(content);
      } finally {
        _pendingWrites--;
        if (_pendingWrites == 0 && _watcherCheckDeferred) {
          _watcherCheckDeferred = false;
          // Run a single coalesced check once all internal writes have settled.
          await _watcher.checkNow();
        }
      }
    });
  }

  Future<void> _runWatcherTask(Future<void> Function() task) {
    if (_pendingWrites > 0) {
      // Suppress self-triggered or overlapping watcher reads while internal
      // writes are queued/active; one coalesced check runs after they settle.
      _watcherCheckDeferred = true;
      return Future<void>.value();
    }
    return _enqueueIo(() async {
      if (_pendingWrites > 0) {
        _watcherCheckDeferred = true;
        return;
      }
      await task();
    });
  }

  Future<R> _enqueueIo<R>(Future<R> Function() action) {
    final previous = _ioChain;
    final completer = Completer<void>();
    _ioChain = completer.future;

    Future<R> run() async {
      await previous;
      try {
        return await action();
      } finally {
        completer.complete();
      }
    }

    return run();
  }

  /// Starts the handler.
  ///
  /// Performs a single initial load (if the target file exists) and starts
  /// watching the file for external changes.
  Future<void> start() => _enqueueIo(() => _watcher.start());

  /// Stops the handler and its file watcher.
  Future<void> stop() => _enqueueIo(() => _watcher.stop());
}
