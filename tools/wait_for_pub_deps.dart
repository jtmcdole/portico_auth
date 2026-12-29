import 'dart:convert';
import 'dart:io';

/// Waits until every sibling `portico_auth_*` dependency declared in the tagged
/// package's `pubspec.yaml` has a matching non-retracted version indexed on
/// pub.dev.
///
/// Uses only the Dart standard library so it can run before `melos bootstrap`
/// or `dart pub get` on a fresh checkout.
Future<void> main(List<String> args) async {
  var ref = Platform.environment['GITHUB_REF'] ?? '';
  var timeoutSeconds = 180;
  var intervalSeconds = 10;
  var pubApiBase = 'https://pub.dev/api/packages';

  for (final arg in args) {
    if (arg.startsWith('--ref=')) {
      ref = arg.substring('--ref='.length);
    } else if (arg.startsWith('--timeout=')) {
      timeoutSeconds = int.parse(arg.substring('--timeout='.length));
    } else if (arg.startsWith('--interval=')) {
      intervalSeconds = int.parse(arg.substring('--interval='.length));
    } else if (arg.startsWith('--api-base=')) {
      pubApiBase = arg.substring('--api-base='.length);
    }
  }

  final tag = ref.startsWith('refs/tags/')
      ? ref.substring('refs/tags/'.length)
      : ref;
  final match = RegExp(
    r'^([a-z0-9_]+)-v([0-9]+\.[0-9]+\.[0-9]+.*)$',
  ).firstMatch(tag);
  if (match == null) {
    stdout.writeln(
      'Ref "$ref" is not a single-package release tag; skipping sibling wait.',
    );
    return;
  }

  final packageName = match.group(1)!;
  final pubspecFile = File('packages/$packageName/pubspec.yaml');
  if (!pubspecFile.existsSync()) {
    stdout.writeln(
      'No pubspec found at ${pubspecFile.path}; skipping sibling wait.',
    );
    return;
  }

  final siblingDeps = parseSiblingDependencies(pubspecFile.readAsStringSync());
  if (siblingDeps.isEmpty) {
    stdout.writeln(
      '$packageName has no sibling portico_auth_* dependencies; ready to publish.',
    );
    return;
  }

  stdout.writeln(
    'Waiting for pub.dev to index sibling dependencies of $packageName: '
    '${siblingDeps.entries.map((e) => '${e.key} (${e.value})').join(', ')}',
  );

  final deadline = DateTime.now().toUtc().add(
    Duration(seconds: timeoutSeconds),
  );
  final pending = Map<String, _VersionConstraint>.fromEntries(
    siblingDeps.entries.map(
      (e) => MapEntry(e.key, _VersionConstraint.parse(e.value)),
    ),
  );

  final client = HttpClient()..connectionTimeout = const Duration(seconds: 10);
  try {
    while (pending.isNotEmpty) {
      final resolved = <String>[];
      for (final entry in pending.entries) {
        final dep = entry.key;
        final constraint = entry.value;
        final versions = await _fetchPublishedVersions(client, pubApiBase, dep);
        final matched = versions
            .where((v) => constraint.allows(v))
            .fold<_SemVer?>(
              null,
              (best, next) =>
                  best == null || next.compareTo(best) > 0 ? next : best,
            );
        if (matched != null) {
          stdout.writeln(
            '  [ready] $dep satisfies ${siblingDeps[dep]} (matched $matched on pub.dev)',
          );
          resolved.add(dep);
        } else {
          final latest = versions.isEmpty ? 'none' : versions.last.toString();
          stdout.writeln(
            '  [waiting] $dep needs ${siblingDeps[dep]} (latest on pub.dev: $latest)',
          );
        }
      }

      for (final dep in resolved) {
        pending.remove(dep);
      }

      if (pending.isEmpty) {
        stdout.writeln(
          'All sibling dependencies of $packageName are live on pub.dev.',
        );
        return;
      }

      final remaining = deadline.difference(DateTime.now().toUtc());
      if (remaining <= Duration.zero) {
        final missing = pending.keys
            .map((k) => '$k (${siblingDeps[k]})')
            .join(', ');
        stderr.writeln(
          '::error::Timed out after ${timeoutSeconds}s waiting for pub.dev to index: $missing',
        );
        exitCode = 1;
        return;
      }

      final sleepFor = remaining < Duration(seconds: intervalSeconds)
          ? remaining
          : Duration(seconds: intervalSeconds);
      await Future<void>.delayed(sleepFor);
    }
  } finally {
    client.close(force: true);
  }
}

/// Extracts `portico_auth_*` entries from the top-level `dependencies:` section
/// of a `pubspec.yaml` string.
Map<String, String> parseSiblingDependencies(String yaml) {
  final result = <String, String>{};
  var inDependencies = false;

  for (final rawLine in const LineSplitter().convert(yaml)) {
    final trimmed = rawLine.trim();
    if (trimmed.isEmpty || trimmed.startsWith('#')) continue;

    final indent = rawLine.length - rawLine.trimLeft().length;
    if (indent == 0) {
      inDependencies = trimmed == 'dependencies:';
      continue;
    }
    if (!inDependencies) continue;

    final depMatch = RegExp(
      r'^(portico_auth_[a-z0-9_]+)\s*:\s*(.*)$',
    ).firstMatch(trimmed);
    if (depMatch == null) continue;

    final name = depMatch.group(1)!;
    var constraint = depMatch.group(2)!.trim();
    final commentIdx = constraint.indexOf('#');
    if (commentIdx >= 0) {
      constraint = constraint.substring(0, commentIdx).trim();
    }
    if ((constraint.startsWith("'") && constraint.endsWith("'")) ||
        (constraint.startsWith('"') && constraint.endsWith('"'))) {
      constraint = constraint.substring(1, constraint.length - 1).trim();
    }
    if (constraint.isNotEmpty) {
      result[name] = constraint;
    }
  }
  return result;
}

Future<List<_SemVer>> _fetchPublishedVersions(
  HttpClient client,
  String pubApiBase,
  String packageName,
) async {
  try {
    final uri = Uri.parse('$pubApiBase/$packageName');
    final request = await client
        .getUrl(uri)
        .timeout(const Duration(seconds: 10));
    request.headers.set('Accept', 'application/vnd.pub.v2+json');
    request.headers.set('User-Agent', 'portico-auth-release-wait/1.0');
    final response = await request.close().timeout(const Duration(seconds: 10));
    final body = await response
        .transform(utf8.decoder)
        .join()
        .timeout(const Duration(seconds: 10));

    if (response.statusCode != HttpStatus.ok) {
      return const [];
    }
    final decoded = jsonDecode(body);
    if (decoded is! Map<String, dynamic>) return const [];
    final rawVersions = decoded['versions'];
    if (rawVersions is! List) return const [];

    final parsed = <_SemVer>[];
    for (final entry in rawVersions) {
      if (entry is! Map<String, dynamic>) continue;
      if (entry['retracted'] == true) continue;
      final raw = entry['version'];
      if (raw is! String) continue;
      final ver = _SemVer.tryParse(raw);
      if (ver != null) parsed.add(ver);
    }
    parsed.sort();
    return parsed;
  } catch (_) {
    return const [];
  }
}

final class _SemVer implements Comparable<_SemVer> {
  final int major;
  final int minor;
  final int patch;
  final List<String> preRelease;

  const _SemVer(
    this.major,
    this.minor,
    this.patch, [
    this.preRelease = const [],
  ]);

  bool get isPreRelease => preRelease.isNotEmpty;

  static final _pattern = RegExp(
    r'^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$',
  );

  static _SemVer? tryParse(String raw) {
    final m = _pattern.firstMatch(raw.trim());
    if (m == null) return null;
    final pre = m.group(4);
    return _SemVer(
      int.parse(m.group(1)!),
      int.parse(m.group(2)!),
      int.parse(m.group(3)!),
      pre == null ? const [] : pre.split('.'),
    );
  }

  static _SemVer parse(String raw) {
    final v = tryParse(raw);
    if (v == null) throw FormatException('Invalid semantic version: $raw');
    return v;
  }

  @override
  int compareTo(_SemVer other) {
    if (major != other.major) return major.compareTo(other.major);
    if (minor != other.minor) return minor.compareTo(other.minor);
    if (patch != other.patch) return patch.compareTo(other.patch);
    if (preRelease.isEmpty && other.preRelease.isEmpty) return 0;
    if (preRelease.isEmpty) return 1;
    if (other.preRelease.isEmpty) return -1;

    final len = preRelease.length < other.preRelease.length
        ? preRelease.length
        : other.preRelease.length;
    for (var i = 0; i < len; i++) {
      final a = preRelease[i];
      final b = other.preRelease[i];
      if (a == b) continue;
      final aInt = int.tryParse(a);
      final bInt = int.tryParse(b);
      if (aInt != null && bInt != null) return aInt.compareTo(bInt);
      if (aInt != null) return -1;
      if (bInt != null) return 1;
      return a.compareTo(b);
    }
    return preRelease.length.compareTo(other.preRelease.length);
  }

  @override
  String toString() {
    final core = '$major.$minor.$patch';
    return preRelease.isEmpty ? core : '$core-${preRelease.join('.')}';
  }
}

final class _Range {
  final _SemVer? min;
  final bool includeMin;
  final _SemVer? max;
  final bool includeMax;

  const _Range({
    this.min,
    this.includeMin = false,
    this.max,
    this.includeMax = false,
  });

  bool allows(_SemVer version) {
    if (min != null) {
      final cmp = version.compareTo(min!);
      if (cmp < 0 || (cmp == 0 && !includeMin)) return false;
    }
    if (max != null) {
      final cmp = version.compareTo(max!);
      if (cmp > 0 || (cmp == 0 && !includeMax)) return false;
      // Exclude prereleases of an exclusive non-prerelease upper bound
      // (matches pub_semver, e.g., <3.0.0 excludes 3.0.0-alpha.1).
      if (!includeMax &&
          !max!.isPreRelease &&
          version.isPreRelease &&
          version.major == max!.major &&
          version.minor == max!.minor &&
          version.patch == max!.patch) {
        return false;
      }
    }
    return true;
  }
}

final class _VersionConstraint {
  final List<_Range> _ranges;
  final bool _allowPreRelease;

  const _VersionConstraint(this._ranges, {required bool allowPreRelease})
    : _allowPreRelease = allowPreRelease;

  bool allows(_SemVer version) {
    if (version.isPreRelease && !_allowPreRelease) return false;
    return _ranges.every((r) => r.allows(version));
  }

  static _VersionConstraint parse(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty || trimmed == 'any') {
      return const _VersionConstraint([_Range()], allowPreRelease: false);
    }

    if (trimmed.startsWith('^')) {
      final base = _SemVer.parse(trimmed.substring(1));
      final _SemVer upper;
      if (base.major > 0) {
        upper = _SemVer(base.major + 1, 0, 0);
      } else if (base.minor > 0) {
        upper = _SemVer(0, base.minor + 1, 0);
      } else {
        upper = _SemVer(0, 0, base.patch + 1);
      }
      return _VersionConstraint([
        _Range(min: base, includeMin: true, max: upper, includeMax: false),
      ], allowPreRelease: base.isPreRelease);
    }

    final parts = trimmed.split(RegExp(r'\s+'));
    final ranges = <_Range>[];
    var allowPreRelease = false;
    for (final part in parts) {
      if (part.startsWith('>=')) {
        final v = _SemVer.parse(part.substring(2));
        allowPreRelease |= v.isPreRelease;
        ranges.add(_Range(min: v, includeMin: true));
      } else if (part.startsWith('<=')) {
        final v = _SemVer.parse(part.substring(2));
        allowPreRelease |= v.isPreRelease;
        ranges.add(_Range(max: v, includeMax: true));
      } else if (part.startsWith('>')) {
        final v = _SemVer.parse(part.substring(1));
        allowPreRelease |= v.isPreRelease;
        ranges.add(_Range(min: v, includeMin: false));
      } else if (part.startsWith('<')) {
        final v = _SemVer.parse(part.substring(1));
        allowPreRelease |= v.isPreRelease;
        ranges.add(_Range(max: v, includeMax: false));
      } else {
        final v = _SemVer.parse(
          part.startsWith('=') ? part.substring(1) : part,
        );
        allowPreRelease |= v.isPreRelease;
        ranges.add(_Range(min: v, includeMin: true, max: v, includeMax: true));
      }
    }
    return _VersionConstraint(ranges, allowPreRelease: allowPreRelease);
  }
}
