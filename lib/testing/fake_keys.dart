import 'package:encrypted_sync/cloud/cloud_services.dart';
import 'package:encrypted_sync/cloud/cloud_types.dart';
import 'package:encrypted_sync/crypto/key_vault.dart';

import 'fake_cloud.dart';

/// A project as [FakeKeyServer] holds it.
class FakeKeyProject {
  FakeKeyProject(this.ownerId);

  final String ownerId;
  final members = <String>{};
  int? keyVersion;

  /// The owner's certificates of members, by user id.
  final certificates = <String, String>{};

  /// Sealed copies by (version, user id).
  final keys = <(int, String), String>{};

  /// Copies sealed to an account key since replaced.
  final rekeys = <(int, String)>{};

  bool hasMember(String userId) =>
      userId == ownerId || members.contains(userId);
}

/// A script as [FakeKeyServer] holds it.
class FakeKeyScript {
  FakeKeyScript(this.projectId);

  String projectId;
  int? keyVersion;
  final wraps = <CloudScriptKey>[];
}

/// A device in [FakeKeyServer]'s list.
class FakeDevice {
  FakeDevice(this.platform, this.number, this.session);

  final DevicePlatform platform;
  final int number;
  String? session;
  String? publicKey;
  String? certificate;
  String? sealedAccountKey;
  bool removed = false;
  DateTime lastSeen = DateTime(2026);

  /// The app version it last registered with.
  String? appVersion;
}

/// The key tables of the cloud in memory, with the rules of
/// anttila_supabase's `supabase/migrations/20261007120000_schema.sql` and
/// `20261017120000_devices.sql`.
class FakeKeyServer {
  final publicKeys = <String, String>{};
  final recovery = <String, ({String wrapped, bool confirmed})>{};
  final requests = <String, Map<String, DeviceKeyRequest>>{};
  final projects = <String, FakeKeyProject>{};
  final scripts = <String, FakeKeyScript>{};

  /// Emails no account uses: sharing with one is refused.
  final strangers = <String>{};

  /// Each account's devices, by device id.
  final devices = <String, Map<String, FakeDevice>>{};

  /// Sign-ins ended by removing their device.
  final removedSessions = <String>{};
}

/// One account's view of a [FakeKeyServer], from the sign-in [session].
class FakeKeyStore implements CloudKeyStore {
  FakeKeyStore(this.server, this.userId, {this.session});

  final FakeKeyServer server;
  final String userId;
  final String? session;

  /// Refuses a sign-in ended by removing its device.
  void _live() {
    if (server.removedSessions.contains(session)) {
      throw const CloudAccessDenied('this device was signed out');
    }
  }

  @override
  Future<CloudAccountKey?> accountKey() async {
    final publicKey = server.publicKeys[userId];
    if (publicKey == null) return null;
    final wrap = server.recovery[userId]!;
    return CloudAccountKey(
      publicKey: publicKey,
      wrappedKey: wrap.wrapped,
      recoveryConfirmed: wrap.confirmed,
    );
  }

  @override
  Future<void> putAccountKey(String publicKey, String wrappedKey) async {
    final existing = server.publicKeys[userId];
    if (existing != null && existing != publicKey) {
      throw const CloudConflict('the account already has a key');
    }
    server.publicKeys[userId] = publicKey;
    server.recovery[userId] = (wrapped: wrappedKey, confirmed: false);
  }

  @override
  Future<void> confirmRecovery() async {
    final wrap = server.recovery[userId];
    if (wrap == null) throw const CloudNotFound('no recovery code yet');
    server.recovery[userId] = (wrapped: wrap.wrapped, confirmed: true);
  }

  @override
  Future<String?> publicKeyOf(String userId) async => server.publicKeys[userId];

  @override
  Future<({String userId, String publicKey})?> projectOwnerKey(
    String projectId,
  ) async {
    final owner = _project(projectId).ownerId;
    final publicKey = server.publicKeys[owner];
    return publicKey == null ? null : (userId: owner, publicKey: publicKey);
  }

  @override
  Future<void> certifyMembers(
    String projectId,
    Map<String, String> certificates,
  ) async {
    final project = _project(projectId);
    if (project.ownerId != userId) throw const CloudAccessDenied('owner');
    for (final MapEntry(key: user, value: certificate)
        in certificates.entries) {
      if (project.members.contains(user)) {
        project.certificates[user] = certificate;
      }
    }
  }

  @override
  Future<void> requestDeviceKey(
    String deviceId,
    String publicKey, {
    required String commitment,
    String name = '',
  }) async {
    final mine = server.requests.putIfAbsent(userId, () => {});
    final asked = mine[deviceId];
    if (asked?.publicKey == publicKey && asked?.commitment == commitment) {
      return;
    }
    mine[deviceId] = DeviceKeyRequest(
      deviceId: deviceId,
      publicKey: publicKey,
      name: name,
      requestedAt: DateTime(2026),
      commitment: commitment,
    );
  }

  @override
  Future<void> offerDeviceNonce(
    String deviceId,
    String publicKey,
    String nonce,
  ) async {
    final request = server.requests[userId]?[deviceId];
    if (request == null ||
        request.publicKey != publicKey ||
        request.isAnswered) {
      throw const CloudConflict('the request changed or was withdrawn');
    }
    server.requests[userId]![deviceId] = request.copyWith(
      approverNonce: nonce,
      clearDeviceNonce: true,
    );
  }

  @override
  Future<void> revealDeviceNonce(
    String deviceId,
    String publicKey,
    String approverNonce,
    String nonce,
  ) async {
    final request = server.requests[userId]?[deviceId];
    if (request == null ||
        request.publicKey != publicKey ||
        request.approverNonce != approverNonce) {
      throw const CloudConflict('the request changed or was withdrawn');
    }
    server.requests[userId]![deviceId] = request.copyWith(deviceNonce: nonce);
  }

  @override
  Future<List<DeviceKeyRequest>> deviceKeyRequests() async =>
      (server.requests[userId] ?? const {}).values.toList();

  @override
  Future<void> answerDeviceKey(
    String deviceId,
    String publicKey,
    String sealedKey,
  ) async {
    final request = server.requests[userId]?[deviceId];
    if (request == null || request.publicKey != publicKey) {
      throw const CloudConflict('the request changed or was withdrawn');
    }
    server.requests[userId]![deviceId] = request.copyWith(sealedKey: sealedKey);
  }

  @override
  Future<void> clearDeviceKey(String deviceId) async {
    server.requests[userId]?.remove(deviceId);
  }

  @override
  Future<DeviceRegistration> registerDevice(
    String deviceId,
    DevicePlatform platform, {
    String? publicKey,
    String? certificate,
    String? appVersion,
  }) async {
    if (server.removedSessions.contains(session)) {
      throw const CloudGone('this device was signed out');
    }
    if ((publicKey == null) != (certificate == null)) {
      throw const CloudInvalid('a device key comes with its certificate');
    }
    final mine = server.devices.putIfAbsent(userId, () => {});
    final device = mine[deviceId];
    if (device == null) {
      final number =
          mine.values
              .where((d) => d.platform == platform)
              .fold(0, (n, d) => d.number > n ? d.number : n) +
          1;
      mine[deviceId] = FakeDevice(platform, number, session)
        ..publicKey = publicKey
        ..certificate = certificate
        ..appVersion = appVersion;
      return DeviceRegistration(number: number);
    }
    if (device.removed) {
      device
        ..removed = false
        ..session = session
        ..publicKey = null
        ..certificate = null
        ..sealedAccountKey = null
        ..appVersion = appVersion ?? device.appVersion;
      return DeviceRegistration(number: device.number, revived: true);
    }
    device
      ..session = session ?? device.session
      ..appVersion = appVersion ?? device.appVersion;
    if (publicKey != null) {
      device
        ..publicKey = publicKey
        ..certificate = certificate;
    }
    return DeviceRegistration(number: device.number);
  }

  @override
  Future<List<CloudDevice>> devices() async {
    _live();
    return [
      for (final MapEntry(key: id, value: d)
          in (server.devices[userId] ?? const <String, FakeDevice>{}).entries)
        if (!d.removed)
          CloudDevice(
            deviceId: id,
            platform: d.platform,
            number: d.number,
            addedAt: DateTime(2026),
            lastSeenAt: d.lastSeen,
            publicKey: d.publicKey,
            certificate: d.certificate,
            sealedAccountKey: d.sealedAccountKey,
          ),
    ];
  }

  @override
  Future<void> removeDevice(String deviceId) async {
    _live();
    final device = server.devices[userId]?[deviceId];
    if (device == null || device.removed) {
      throw CloudNotFound('no device $deviceId in the list');
    }
    if (device.session != null && device.session == session) {
      throw const CloudInvalid('this is the calling device');
    }
    device
      ..removed = true
      ..sealedAccountKey = null;
    if (device.session case final ended?) server.removedSessions.add(ended);
    server.requests[userId]?.remove(deviceId);
  }

  @override
  Future<void> replaceAccountKey({
    required String publicKey,
    required String wrappedKey,
    required Map<(String, int), String> projectKeys,
    required Map<String, KeptDevice> devices,
  }) async {
    _live();
    final existing = server.publicKeys[userId];
    if (existing == null) throw const CloudNotFound('no key yet');
    if (existing == publicKey) throw const CloudInvalid('the same key');
    final held = [
      for (final MapEntry(key: id, value: project) in server.projects.entries)
        if (project.hasMember(userId))
          for (final (version, user) in project.keys.keys)
            if (user == userId) (id, version),
    ];
    if (held.any((copy) => !projectKeys.containsKey(copy))) {
      throw const CloudConflict('a project key was not sealed again');
    }
    server.publicKeys[userId] = publicKey;
    server.recovery[userId] = (wrapped: wrappedKey, confirmed: false);
    for (final (id, version) in held) {
      final project = server.projects[id]!;
      project.keys[(version, userId)] = projectKeys[(id, version)]!;
      if (version == project.keyVersion) {
        project.rekeys.add((version, userId));
      }
    }
    for (final MapEntry(key: id, value: device)
        in (server.devices[userId] ?? const <String, FakeDevice>{}).entries) {
      device.sealedAccountKey = null;
      final kept = devices[id];
      if (kept == null || device.removed || device.publicKey == null) continue;
      device
        ..sealedAccountKey = kept.sealedKey
        ..certificate = kept.certificate;
    }
    server.requests.remove(userId);
  }

  FakeKeyProject _project(String id) {
    _live();
    final project = server.projects[id];
    if (project == null || !project.hasMember(userId)) {
      throw CloudAccessDenied('no access to project $id');
    }
    return project;
  }

  @override
  Future<List<CloudProjectKey>> projectKeys(String projectId) async {
    final project = _project(projectId);
    return [
      for (final MapEntry(key: (version, user), value: sealed)
          in project.keys.entries)
        if (user == userId || project.ownerId == userId)
          CloudProjectKey(
            version: version,
            userId: user,
            sealedKey: sealed,
            rekey: project.rekeys.contains((version, user)),
          ),
    ];
  }

  @override
  Future<void> putProjectKeys(
    String projectId,
    int version,
    Map<String, String> sealedKeys, {
    required bool isNew,
  }) async {
    final project = _project(projectId);
    for (final user in sealedKeys.keys) {
      if (!project.hasMember(user)) {
        throw CloudInvalid('$user is not a member');
      }
    }
    final current = project.keyVersion ?? 0;
    if (isNew) {
      if (project.ownerId != userId) throw const CloudAccessDenied('owner');
      if (version <= current) throw const CloudConflict('version exists');
      if (version > current + 1) throw const CloudInvalid('skips ahead');
      if (!sealedKeys.containsKey(userId)) {
        throw const CloudInvalid('owner copy');
      }
      project.keyVersion = version;
    } else if (!project.keys.containsKey((version, userId))) {
      throw const CloudAccessDenied('not yours to share');
    }
    for (final MapEntry(key: user, value: sealed) in sealedKeys.entries) {
      if (project.ownerId == userId) {
        project.keys[(version, user)] = sealed;
      } else {
        project.keys.putIfAbsent((version, user), () => sealed);
      }
    }
  }

  @override
  Future<List<CloudScriptKey>> scriptKeys(String scriptId) async {
    final script = server.scripts[scriptId]!;
    _project(script.projectId);
    return List.of(script.wraps);
  }

  @override
  Future<Map<String, List<CloudScriptKey>>> scriptKeysOf(
    Iterable<String> scriptIds,
  ) async {
    _live();
    return {
      for (final id in scriptIds)
        if (server.scripts[id] case final script?
            when server.projects[script.projectId]?.hasMember(userId) ?? false)
          id: List.of(script.wraps),
    };
  }

  @override
  Future<void> putScriptKey(
    String scriptId,
    int version,
    int projectKeyVersion,
    String wrappedKey, {
    required bool isNew,
  }) async {
    final script = server.scripts[scriptId]!;
    final project = _project(script.projectId);
    if (projectKeyVersion < 1 ||
        projectKeyVersion > (project.keyVersion ?? 0)) {
      throw const CloudInvalid('no such project key');
    }
    final current = script.keyVersion ?? 0;
    if (isNew) {
      if (version <= current) throw const CloudConflict('version exists');
      if (version > current + 1) throw const CloudInvalid('skips ahead');
      script.keyVersion = version;
    } else if (!script.wraps.any((w) => w.version == version)) {
      throw const CloudInvalid('never made');
    }
    if (script.wraps.any(
      (w) =>
          w.version == version &&
          w.projectId == script.projectId &&
          w.projectKeyVersion == projectKeyVersion,
    )) {
      return;
    }
    script.wraps.add(
      CloudScriptKey(
        version: version,
        projectId: script.projectId,
        projectKeyVersion: projectKeyVersion,
        wrappedKey: wrappedKey,
      ),
    );
  }
}

/// A keychain in memory.
class FakeKeyVault implements KeyVault {
  final values = <String, String>{};

  /// Whether the keychain refuses, like a Mac's that won't let the app in.
  bool refuse = false;

  @override
  Future<String?> read(String name) async {
    if (refuse) throw const KeychainUnavailable('refused');
    return values[name];
  }

  @override
  Future<void> write(String name, String value) async {
    if (refuse) throw const KeychainUnavailable('refused');
    values[name] = value;
  }

  @override
  Future<void> delete(String name) async => values.remove(name);
}

/// The fake cloud, with projects and scripts also in the key tables.
class KeyedCloud extends FakeCloud {
  KeyedCloud(super.server, super.userId, this.keyServer);

  final FakeKeyServer keyServer;

  @override
  Future<void> claimProject(String id, String title) async {
    final owner = keyServer.projects[id]?.ownerId;
    if (owner != null && owner != userId) {
      throw CloudAccessDenied('project $id belongs to another account');
    }
    await super.claimProject(id, title);
    keyServer.projects.putIfAbsent(id, () => FakeKeyProject(userId));
  }

  @override
  Future<void> addScript(
    String id,
    String projectId,
    String title, {
    bool production = false,
  }) async {
    await super.addScript(id, projectId, title, production: production);
    keyServer.scripts.putIfAbsent(id, () => FakeKeyScript(projectId));
  }

  @override
  Future<List<CloudProject>> projects() async => [
    for (final p in await super.projects())
      if (keyServer.projects[p.id]?.hasMember(userId) ?? true)
        CloudProject(
          id: p.id,
          title: p.title,
          ownerId: keyServer.projects[p.id]?.ownerId ?? p.ownerId,
          // The fake server keeps one role per user; the owner is the owner.
          role: keyServer.projects[p.id]?.ownerId == userId
              ? CloudRole.owner
              : p.role,
          updatedAt: p.updatedAt,
          deletedAt: p.deletedAt,
          keyVersion: keyServer.projects[p.id]?.keyVersion,
        ),
  ];

  @override
  Future<List<CloudScript>> scripts() async => [
    for (final s in await super.scripts())
      if (keyServer.projects[s.projectId]?.hasMember(userId) ?? true)
        CloudScript(
          id: s.id,
          title: s.title,
          projectId: s.projectId,
          role: s.role,
          lastPosition: s.lastPosition,
          updatedAt: s.updatedAt,
          deletedAt: s.deletedAt,
          keyVersion: keyServer.scripts[s.id]?.keyVersion,
        ),
  ];

  /// Shares with the account at [email]: `bob@example.com`, or just `bob`,
  /// is the account `bob`.
  @override
  Future<String> shareProject(String id, String email, CloudRole role) async {
    if (keyServer.strangers.contains(email)) {
      throw CloudNotFound('no account uses $email');
    }
    final project = keyServer.projects[id]!;
    final member = email.endsWith('@example.com')
        ? email.substring(0, email.indexOf('@'))
        : email;
    if (member == project.ownerId) {
      throw const CloudInvalid('the owner has the project already');
    }
    project.members.add(member);
    server.roles[member] = role;
    return member;
  }

  @override
  Future<void> revokeProject(String id, String userId) async {
    final project = keyServer.projects[id]!;
    project.members.remove(userId);
    project.certificates.remove(userId);
  }

  @override
  Future<List<CloudMember>> projectMembers(String id) async => [
    for (final m in keyServer.projects[id]!.members)
      CloudMember(
        userId: m,
        role: server.roles[m] ?? CloudRole.editor,
        certificate: keyServer.projects[id]!.certificates[m],
      ),
  ];

  @override
  Future<bool> hasProject(String id) async =>
      keyServer.projects[id]?.hasMember(userId) ?? await super.hasProject(id);

  @override
  Future<List<CloudPerson>> projectPeople(String id) async {
    final project = keyServer.projects[id]!;
    if (!project.hasMember(userId)) {
      throw const CloudAccessDenied('not in the project');
    }
    CloudPerson person(String user, CloudRole role) => CloudPerson(
      userId: user,
      email: '$user@example.com',
      role: role,
      hasKey: project.keys.containsKey((project.keyVersion, user)),
      name: server.names[user],
    );
    final members =
        [
          for (final m in project.members)
            person(m, server.roles[m] ?? CloudRole.editor),
        ]..sort((a, b) {
          final byRole = b.role.index.compareTo(a.role.index);
          return byRole != 0 ? byRole : a.email.compareTo(b.email);
        });
    return [person(project.ownerId, CloudRole.owner), ...members];
  }

  @override
  Future<void> moveScript(String id, String projectId) async {
    await super.moveScript(id, projectId);
    keyServer.scripts[id]!.projectId = projectId;
  }
}
