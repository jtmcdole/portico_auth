import 'dart:io';

import 'package:logging/logging.dart';
import 'package:path/path.dart' as p;
import 'package:portico_auth_roles/portico_auth_roles.dart';
import 'package:portico_auth_storage_yaml/portico_auth_storage_yaml_io.dart';
import 'package:portico_auth_storage_yaml/src/extensions.dart';
import 'package:portico_auth_storage_yaml/src/io/atomic_file_writer.dart';
import 'package:portico_auth_storage_yaml/src/io/yaml_file_watcher.dart';
import 'package:test/test.dart';
import 'package:yaml/yaml.dart';

void main() {
  group('External YAML reload eviction and malformed-YAML resilience', () {
    test(
      'reloading roles YAML removes assignments and roles deleted externally',
      () async {
        final roles = AuthRolesYaml();
        await roles.createRole(
          const Role(name: 'admin', displayName: 'Admin', description: 'Root'),
        );
        await roles.createRole(
          const Role(name: 'viewer', displayName: 'Viewer', description: 'RO'),
        );
        await roles.assignRole(userId: 'alice', roleName: 'admin');
        await roles.assignRole(userId: 'alice', roleName: 'viewer');

        // External operator removes the admin assignment and the viewer role.
        roles.update('''
kind: roles
roles:
  - name: admin
    display_name: Admin
    description: Root
    is_active: true
assignments: []
''');

        expect(await roles.getUserAssignments('alice'), isEmpty);
        expect(await roles.getRole('viewer'), isNull);
        expect(await roles.getRole('admin'), isNotNull);

        // Subsequent unrelated write must not resurrect removed entries.
        String? savedYaml;
        roles.onYamlUpdate = (yaml) => savedYaml = yaml;
        await roles.assignRole(userId: 'bob', roleName: 'admin');

        final reloaded = AuthRolesYaml(yaml: savedYaml);
        expect(await reloaded.getUserAssignments('alice'), isEmpty);
        expect(await reloaded.getRole('viewer'), isNull);
        expect(await reloaded.getUserAssignments('bob'), hasLength(1));
      },
    );

    test(
      'reloading tokens YAML removes refresh tokens deleted externally',
      () async {
        final tokens = AuthTokensYaml();
        final now = DateTime.utc(2026, 6, 1, 12);
        await tokens.recordRefreshToken(
          serial: 's1',
          userId: 'alice',
          initial: now,
          lastUpdate: now,
          counter: 1,
          name: 'device-1',
        );
        await tokens.recordRefreshToken(
          serial: 's2',
          userId: 'bob',
          initial: now,
          lastUpdate: now,
          counter: 3,
          name: 'device-2',
        );

        // External process revokes s1 by omitting it from YAML.
        tokens.update('''
kind: credentials
credentials:
  - serial: s2
    user_id: bob
    name: device-2
    initial_time: 2026-06-01T12:00:00.000Z
    last_time: 2026-06-01T12:00:00.000Z
    counter: 3
''');

        expect(
          await tokens.getRefreshTokenCounter(serial: 's1', userId: 'alice'),
          isEmpty,
        );
        expect(
          await tokens.getRefreshTokenCounter(serial: 's2', userId: 'bob'),
          [3],
        );

        // Next write must not resurrect s1.
        String? savedYaml;
        tokens.onYamlUpdate = (yaml) => savedYaml = yaml;
        await tokens.updateRefreshTokenCounter(
          serial: 's2',
          userId: 'bob',
          lastUpdate: now.add(const Duration(minutes: 1)),
          counter: 4,
        );
        final reloaded = AuthTokensYaml(yaml: savedYaml);
        expect(
          await reloaded.getRefreshTokenCounter(serial: 's1', userId: 'alice'),
          isEmpty,
        );
        expect(
          await reloaded.getRefreshTokenCounter(serial: 's2', userId: 'bob'),
          [4],
        );
      },
    );

    test(
      'malformed YAML reload preserves existing roles, tokens, and credentials state',
      () async {
        final roles = AuthRolesYaml();
        await roles.createRole(
          const Role(name: 'admin', displayName: 'Admin', description: 'Root'),
        );
        await roles.assignRole(userId: 'alice', roleName: 'admin');

        expect(
          () => roles.update('kind: roles\nroles: [broken'),
          throwsA(anything),
        );
        expect(await roles.getUserAssignments('alice'), hasLength(1));

        final tokens = AuthTokensYaml();
        final now = DateTime.utc(2026, 6, 1, 12);
        await tokens.recordRefreshToken(
          serial: 's1',
          userId: 'alice',
          initial: now,
          lastUpdate: now,
          counter: 2,
          name: 'dev',
        );
        expect(
          () => tokens.update('kind: credentials\ncredentials: "not-a-list"'),
          throwsA(anything),
        );
        expect(
          await tokens.getRefreshTokenCounter(serial: 's1', userId: 'alice'),
          [2],
        );

        final creds = AuthCredentialsYaml();
        await creds.createUser(
          userId: 'alice',
          salt: 'salt1',
          hash: 'hash1',
          creationTime: now,
        );
        expect(
          () => creds.update('kind: user_credentials\ncredentials: 123'),
          throwsA(anything),
        );
        expect((await creds.getPasswordHash('alice')).hash, 'hash1');
      },
    );
  });

  group('Awaitable serialized YAML persistence and watcher coordination', () {
    late Directory tempDir;

    setUp(() async {
      tempDir = await Directory.systemTemp.createTemp('portico_yaml_sync_');
    });

    tearDown(() async {
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
    });

    test(
      'mutating operations await disk persistence before returning',
      () async {
        final factory = AuthYamlIoFactory(baseDir: tempDir);
        final credsHandler = factory.createCredentialsHandler();
        final rolesHandler = factory.createRolesHandler();
        final tokensHandler = factory.createTokensHandler();
        await credsHandler.start();
        await rolesHandler.start();
        await tokensHandler.start();
        addTearDown(() async {
          await credsHandler.stop();
          await rolesHandler.stop();
          await tokensHandler.stop();
        });

        final now = DateTime.utc(2026, 6, 1, 12);
        await credsHandler.internal.createUser(
          userId: 'alice@example.com',
          salt: 'saltA',
          hash: 'hashA',
          creationTime: now,
        );
        final credsFile = File(p.join(tempDir.path, 'credentials.yaml'));
        expect(credsFile.existsSync(), isTrue);
        expect(credsFile.readAsStringSync(), contains('alice@example.com'));

        await rolesHandler.internal.createRole(
          const Role(name: 'admin', displayName: 'Admin', description: 'Root'),
        );
        final rolesFile = File(p.join(tempDir.path, 'roles.yaml'));
        expect(rolesFile.existsSync(), isTrue);
        expect(rolesFile.readAsStringSync(), contains('name: admin'));

        await tokensHandler.internal.recordRefreshToken(
          serial: 'ser-1',
          userId: 'alice@example.com',
          initial: now,
          lastUpdate: now,
          counter: 1,
          name: 'dev',
        );
        final tokensFile = File(p.join(tempDir.path, 'tokens.yaml'));
        expect(tokensFile.existsSync(), isTrue);
        expect(tokensFile.readAsStringSync(), contains('ser-1'));
      },
    );

    test(
      'concurrent mutations serialize disk writes without clobbering or watcher rollback',
      () async {
        final factory = AuthYamlIoFactory(baseDir: tempDir);
        final handler = factory.createCredentialsHandler();
        await handler.start();
        addTearDown(handler.stop);

        final now = DateTime.utc(2026, 6, 1, 12);
        await Future.wait([
          for (var i = 0; i < 12; i++)
            handler.internal.createUser(
              userId: 'user_$i@example.com',
              salt: 'salt_$i',
              hash: 'hash_$i',
              creationTime: now,
            ),
        ]);

        // Allow any pending filesystem watch events to settle.
        await Future<void>.delayed(const Duration(milliseconds: 300));

        // Both in-memory state and disk file must contain every created user.
        final diskContent = await File(
          p.join(tempDir.path, 'credentials.yaml'),
        ).readAsString();
        final reloaded = AuthCredentialsYaml(yaml: diskContent);
        for (var i = 0; i < 12; i++) {
          final uid = 'user_$i@example.com';
          expect((await handler.internal.getPasswordHash(uid)).hash, 'hash_$i');
          expect((await reloaded.getPasswordHash(uid)).hash, 'hash_$i');
        }
      },
    );

    test('AuthYamlIoHandler.start performs a single startup load', () async {
      final file = File(p.join(tempDir.path, 'tokens.yaml'));
      await file.writeAsString('''
kind: credentials
credentials:
  - serial: s-init
    user_id: alice
    name: dev
    initial_time: 2026-06-01T12:00:00.000Z
    last_time: 2026-06-01T12:00:00.000Z
    counter: 1
''');

      final tokens = AuthTokensYaml();
      var loadCount = 0;
      final handler = AuthYamlIoHandler(
        tokens,
        file,
        onExternalUpdate: (yaml) {
          loadCount++;
          tokens.update(yaml);
        },
        setOnYamlUpdate: (cb) => tokens.onYamlUpdate = cb,
      );
      await handler.start();
      addTearDown(handler.stop);

      expect(loadCount, 1);
      expect(
        await tokens.getRefreshTokenCounter(serial: 's-init', userId: 'alice'),
        [1],
      );
    });

    test(
      'failed disk write propagates error and allows subsequent writes to succeed',
      () async {
        final blockedPath = p.join(tempDir.path, 'blocked.yaml');
        await Directory(blockedPath).create();

        final creds = AuthCredentialsYaml();
        final handler = AuthYamlIoHandler(
          creds,
          File(blockedPath),
          onExternalUpdate: creds.update,
          setOnYamlUpdate: (cb) => creds.onYamlUpdate = cb,
        );
        await handler.start();
        addTearDown(handler.stop);

        await expectLater(
          () => creds.createUser(
            userId: 'alice',
            salt: 's1',
            hash: 'h1',
            creationTime: DateTime.utc(2026),
          ),
          throwsA(isA<FileSystemException>()),
        );

        // Remove obstructing directory; next write must not be stalled by prior error.
        await Directory(blockedPath).delete();
        await creds.createUser(
          userId: 'bob',
          salt: 's2',
          hash: 'h2',
          creationTime: DateTime.utc(2026),
        );
        expect(File(blockedPath).readAsStringSync(), contains('bob'));
      },
    );
  });

  group('AtomicFileWriter hardening', () {
    late Directory tempDir;

    setUp(() async {
      tempDir = await Directory.systemTemp.createTemp('portico_atomic_hard_');
    });

    tearDown(() async {
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
    });

    test('generates high-entropy 32-character hex temp suffixes', () {
      final file = File(p.join(tempDir.path, 'creds.yaml'));
      final writer = AtomicFileWriter(file);
      final s1 = writer.generateTempSuffix();
      final s2 = writer.generateTempSuffix();
      expect(s1, matches(RegExp(r'^[0-9a-f]{32}$')));
      expect(s2, matches(RegExp(r'^[0-9a-f]{32}$')));
      expect(s1, isNot(equals(s2)));
    });

    test(
      'cleans up temp file on failure without masking the original error',
      () async {
        final target = File(p.join(tempDir.path, 'blocked.yaml'));
        await Directory(target.path).create();
        final writer = AtomicFileWriter(target);

        await expectLater(
          () => writer.writeString('secret: data'),
          throwsA(isA<FileSystemException>()),
        );

        final leftovers = tempDir
            .listSync()
            .where((e) => e.path.contains('blocked.yaml.'))
            .toList();
        expect(leftovers, isEmpty);
      },
    );

    test(
      'enforces 0600 permissions on POSIX platforms across initial and overwrite writes',
      () async {
        final file = File(p.join(tempDir.path, 'credentials.yaml'));
        final writer = AtomicFileWriter(file);

        await writer.writeString('secret: first');
        expect((await file.stat()).mode & 0x1ff, 0x180);

        // Even if permissions were widened externally, next atomic write restores 0600.
        await Process.run('chmod', ['644', file.path]);
        await writer.writeString('secret: second');
        expect((await file.stat()).mode & 0x1ff, 0x180);
      },
      skip: Platform.isWindows
          ? 'POSIX mode bits are not enforced on Windows'
          : null,
    );
  });

  group('YamlFileWatcher rename detection, UTF-8 hashing, and sanitized logs', () {
    late Directory tempDir;

    setUp(() async {
      tempDir = await Directory.systemTemp.createTemp('portico_watcher_hard_');
    });

    tearDown(() async {
      if (await tempDir.exists()) {
        await tempDir.delete(recursive: true);
      }
    });

    test(
      'matches atomic move events by destination path and detects atomic writes',
      () async {
        final target = File(p.join(tempDir.path, 'watched.yaml'));
        final observed = <String>[];
        final watcher = YamlFileWatcher(target, onChange: observed.add);

        final tempPath = p.join(tempDir.path, 'watched.yaml.abcdef123456.tmp');
        final unrelatedPath = p.join(tempDir.path, 'other.yaml');
        expect(
          watcher.matchesTargetPaths(tempPath, destination: target.path),
          isTrue,
        );
        expect(
          watcher.matchesTargetPaths(tempPath, destination: unrelatedPath),
          isFalse,
        );

        await watcher.start();
        addTearDown(watcher.stop);

        // Live atomic temp-file + rename update from an external writer.
        final externalWriter = AtomicFileWriter(target);
        await externalWriter.writeString(
          'kind: roles\nroles: []\nassignments: []\n',
        );

        for (var i = 0; i < 20 && observed.isEmpty; i++) {
          await Future<void>.delayed(const Duration(milliseconds: 50));
        }
        expect(observed, hasLength(1));
        expect(observed.single, contains('kind: roles'));
      },
    );

    test(
      'detects non-ASCII UTF-8 content changes whose low byte matches ASCII',
      () async {
        final target = File(p.join(tempDir.path, 'utf8.yaml'));

        // U+0041 ('A') and U+0141 ('Ł') share identical low byte 0x41.
        await target.writeAsString('name: A\n');
        final observed = <String>[];
        final watcher = YamlFileWatcher(target, onChange: observed.add);
        await watcher.start();
        addTearDown(watcher.stop);

        expect(observed, ['name: A\n']);

        await target.writeAsString('name: \u0141\n');
        await watcher.checkNow();

        expect(observed, ['name: A\n', 'name: \u0141\n']);
      },
    );

    test(
      'logs sanitized error messages without leaking secret YAML source spans',
      () async {
        final target = File(p.join(tempDir.path, 'broken_secrets.yaml'));
        const secretSalt = 'SUPER_SECRET_SALT_LEAK_TEST';
        const secretHash = 'SUPER_SECRET_HASH_LEAK_TEST';
        await target.writeAsString('''
kind: user_credentials
credentials:
  - user_id: alice
    salt: $secretSalt
    hash: $secretHash
    broken: [unclosed
''');

        final records = <LogRecord>[];
        final sub = Logger.root.onRecord.listen(records.add);
        addTearDown(sub.cancel);

        final creds = AuthCredentialsYaml();
        final watcher = YamlFileWatcher(target, onChange: creds.update);
        await watcher.start();
        addTearDown(watcher.stop);

        expect(records, isNotEmpty);
        final combinedLogs = records
            .map((r) => '${r.message} ${r.error ?? ''}')
            .join('\n');
        expect(combinedLogs, isNot(contains(secretSalt)));
        expect(combinedLogs, isNot(contains(secretHash)));
      },
    );
  });

  group('YAML alias expansion cap and cycle protection', () {
    test(
      'rejects exponential YAML alias expansion bomb with FormatException',
      () {
        const bomb = '''
a: &a [1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]
e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]
f: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e, *e]
''';
        final doc = loadYaml(bomb) as YamlMap;
        expect(() => doc.asMap, throwsFormatException);
      },
    );

    test(
      'allows legitimate small YAML anchors while honoring custom node caps',
      () {
        const small = '''
defaults: &def
  active: true
  role: viewer
user1: *def
user2: *def
''';
        final doc = loadYaml(small) as YamlMap;
        final converted = doc.asMap;
        expect((converted['user1'] as Map)['role'], 'viewer');
        expect((converted['user2'] as Map)['active'], isTrue);
        expect(() => doc.toMap(maxNodes: 3), throwsFormatException);
      },
    );
  });
}
