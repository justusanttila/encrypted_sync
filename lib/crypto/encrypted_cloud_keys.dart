part of 'encrypted_cloud.dart';

/// [ContentKeys] from the account's [Keyring], finding current versions in
/// the cloud's key tables and listings.
///
/// A project's key changes when a member leaves or is removed, or replaced
/// their account key after removing a device: the owner's device makes a
/// new version for the members left, and each script gets a
/// new key under it the next time an editor writes it. What was written
/// before stays under the old keys, which every member keeps (a member
/// added later is given every version), so history reads as before. The
/// one removed keeps only what it could read already.
///
/// Only the owner's devices hand out a project's keys, and only to members
/// they certified ([Keyring.certifyMember]): the cloud's member list alone
/// gets nobody a key. A member takes a copy only when the owner (or the
/// member itself) sealed it.
class KeyringContentKeys implements ContentKeys {
  KeyringContentKeys({
    required this.keyring,
    required this.directory,
    required this.projectOf,
  });

  final Keyring keyring;

  /// For members, roles and the listed key versions.
  final CloudDirectory directory;

  /// The project a script is in, as this device has it.
  final Future<String?> Function(String scriptId) projectOf;

  final _projectWrite = <String, VersionedKey>{};
  final _scriptWrite = <String, ({String projectId, VersionedKey key})>{};

  /// Each project's key version as the cloud last listed it.
  Map<String, int>? _listed;

  CloudKeyStore get _keys => keyring.keys;

  String get _me => keyring.accountId;

  @override
  bool get isUnlocked => keyring.isUnlocked;

  /// Drops the current versions this device remembers for a project (and
  /// its scripts) or a script.
  void forget({String? projectId, String? scriptId}) {
    if (projectId != null) {
      _projectWrite.remove(projectId);
      _scriptWrite.removeWhere((_, s) => s.projectId == projectId);
    }
    if (scriptId != null) _scriptWrite.remove(scriptId);
  }

  @override
  void observe({
    Iterable<CloudProject> projects = const [],
    Iterable<CloudScript> scripts = const [],
  }) {
    for (final p in projects) {
      final version = p.keyVersion ?? 0;
      (_listed ??= {})[p.id] = version;
      if ((_projectWrite[p.id]?.version ?? version) < version) {
        forget(projectId: p.id);
      }
    }
    for (final s in scripts) {
      final cached = _scriptWrite[s.id];
      if (cached == null) continue;
      if (cached.projectId != s.projectId ||
          (s.keyVersion ?? 0) > cached.key.version) {
        forget(scriptId: s.id);
      }
    }
  }

  void _requireUnlocked() {
    if (!keyring.isUnlocked) {
      throw const CloudLocked('The account key is not on this device');
    }
  }

  /// The project's current key version as far as this device can tell:
  /// the newest it sees in [rows] (all of them, for the owner), the
  /// listing, or opened before.
  Future<int> _currentVersion(
    String projectId,
    List<CloudProjectKey> rows,
  ) async {
    if (_listed == null || !_listed!.containsKey(projectId)) {
      observe(projects: await directory.projects());
    }
    return [
      _listed?[projectId] ?? 0,
      await keyring.highestSeen(projectId),
      for (final r in rows) r.version,
    ].reduce(_max);
  }

  @override
  Future<VersionedKey> projectWriteKey(String projectId) async {
    _requireUnlocked();
    final cached = _projectWrite[projectId];
    if (cached != null) return cached;
    for (var attempt = 0; ; attempt++) {
      final rows = await _keys.projectKeys(projectId);
      final current = await _currentVersion(projectId, rows);
      final latest = await keyring.latestProjectKey(projectId, rows);
      if (latest != null) {
        if (latest.version < current) {
          // Writing with a key someone who left also holds would let them
          // read it: wait for the new one.
          throw CloudLocked('Waiting for key $current of project $projectId');
        }
        return _projectWrite[projectId] = latest;
      }
      if (current > 0) {
        throw CloudLocked('Project $projectId\'s key was not given to you');
      }
      try {
        final key = await keyring.makeProjectKey(
          projectId,
          1,
          members: await _publicKeys((await _certified(projectId, 1)).keys),
        );
        return _projectWrite[projectId] = VersionedKey(1, key);
      } on CloudConflict {
        // Another of the owner's devices made it first: read it.
        if (attempt >= 2) rethrow;
        _listed?.remove(projectId);
      } on CloudAccessDenied {
        throw CloudLocked('Project $projectId has no key from its owner yet');
      }
    }
  }

  /// The members of a project this account certified, by user id to the
  /// key version they are certified up to, but those it removed. With
  /// [version], only those certified for it.
  Future<Map<String, int>> _certified(String projectId, [int? version]) async {
    final removed = await keyring.removalsOf(projectId);
    return {
      for (final member in await directory.projectMembers(projectId))
        if (member.userId != _me && !removed.contains(member.userId))
          if (await keyring.certifiedVersion(projectId, member)
              case final certified? when certified >= (version ?? 0))
            member.userId: certified,
    };
  }

  /// The public keys of [users] that have one this device knows them by,
  /// by user id (see [Keyring.trustedKeyOf]).
  Future<Map<String, String>> _publicKeys(Iterable<String> users) async => {
    for (final user in users) user: ?await keyring.trustedKeyOf(user),
  };

  @override
  Future<Uint8List> projectReadKey(String projectId, int version) async {
    _requireUnlocked();
    final key = await keyring.projectKey(projectId, version);
    if (key == null) {
      throw CloudLocked('No key $version for project $projectId here');
    }
    return key;
  }

  @override
  Future<VersionedKey> scriptWriteKey(String scriptId) async {
    _requireUnlocked();
    final cached = _scriptWrite[scriptId];
    if (cached != null) return cached.key;
    final projectId = await projectOf(scriptId);
    if (projectId == null) throw CloudLocked('Script $scriptId is not here');
    for (var attempt = 0; ; attempt++) {
      final project = await projectWriteKey(projectId);
      var wraps = await _keys.scriptKeys(scriptId);
      if (wraps.isEmpty) {
        try {
          final key = await keyring.makeScriptKey(
            scriptId,
            1,
            projectId: projectId,
            projectKeyVersion: project.version,
          );
          _scriptWrite[scriptId] = (projectId: projectId, key: key);
          return key;
        } on CloudConflict {
          if (attempt >= 2) rethrow;
          continue;
        }
      }
      if (await _wrapInto(scriptId, projectId, project, wraps)) {
        wraps = await _keys.scriptKeys(scriptId);
      }
      final latest = wraps.map((w) => w.version).reduce(_max);
      final current = wraps.any(
        (w) =>
            w.version == latest &&
            w.projectId == projectId &&
            w.projectKeyVersion >= project.version,
      );
      if (!current) {
        // The project's key changed since this key was made: the script
        // gets a new one, which only the members now hold.
        try {
          final key = await keyring.makeScriptKey(
            scriptId,
            latest + 1,
            projectId: projectId,
            projectKeyVersion: project.version,
          );
          _scriptWrite[scriptId] = (projectId: projectId, key: key);
          return key;
        } on CloudConflict {
          if (attempt >= 2) rethrow;
          continue;
        } on CloudAccessDenied {
          // A viewer makes no keys; its comments go under the newest one
          // until an editor's device makes the next.
        }
      }
      final key = VersionedKey(latest, await scriptReadKey(scriptId, latest));
      _scriptWrite[scriptId] = (projectId: projectId, key: key);
      return key;
    }
  }

  @override
  Future<Uint8List> scriptReadKey(String scriptId, int version) async {
    _requireUnlocked();
    final key = await keyring.scriptKey(scriptId, version);
    if (key == null) {
      throw CloudLocked('No key $version for script $scriptId here');
    }
    return key;
  }

  @override
  Future<void> openScriptKeys(Map<String, int> wanted) async {
    if (!keyring.isUnlocked) return;
    await keyring.openScriptKeys(wanted);
  }

  @override
  Future<void> scriptMoved(String scriptId, String projectId) async {
    _requireUnlocked();
    forget(scriptId: scriptId);
    final VersionedKey project;
    try {
      project = await projectWriteKey(projectId);
    } on CloudLocked {
      // Its owner has not given this account the project's key yet: an
      // editor's device that has it wraps the script's keys when it writes.
      return;
    }
    await _wrapInto(
      scriptId,
      projectId,
      project,
      await _keys.scriptKeys(scriptId),
    );
  }

  /// Wraps every version of a script's key that [projectId]'s members
  /// cannot open, and this device can, under the project's key: after the
  /// script moved there, by whichever of its editors' devices gets there
  /// first. Returns whether it wrapped any.
  Future<bool> _wrapInto(
    String scriptId,
    String projectId,
    VersionedKey project,
    List<CloudScriptKey> wraps,
  ) async {
    final there = {
      for (final w in wraps)
        if (w.projectId == projectId) w.version,
    };
    final missing = {
      for (final w in wraps)
        if (!there.contains(w.version)) w.version,
    };
    var wrapped = false;
    for (final version in missing) {
      try {
        await keyring.rewrapScriptKey(
          scriptId,
          version,
          projectId: projectId,
          projectKeyVersion: project.version,
        );
        wrapped = true;
      } on CloudConflict {
        // Wrapped there meanwhile.
      } on CloudAccessDenied {
        // A viewer may not wrap keys, and a version this device cannot open
        // it cannot wrap: an editor's device that can will.
      }
    }
    return wrapped;
  }

  /// [tendProject] for every project this account owns, after certifying
  /// again members certified with an account key since replaced. On a
  /// device from before sealed copies named their sealer, the first round
  /// that gets through seals every project's copies again, and from then
  /// on old copies are refused.
  Future<void> tendProjects() async {
    _requireUnlocked();
    await keyring.recertify();
    final projects = await directory.projects();
    observe(projects: projects);
    var tended = true;
    for (final p in projects) {
      if (p.role == CloudRole.owner && !p.isDeleted && p.keyVersion != null) {
        try {
          await tendProject(p.id);
        } on CryptoFailure {
          // A copy here doesn't open: left for the next round.
          tended = false;
        }
      }
    }
    if (tended && keyring.isLegacy) await keyring.endLegacy();
  }

  @override
  Future<void> tendProject(String projectId) async {
    _requireUnlocked();
    final rows = await _keys.projectKeys(projectId);
    // Made at the first write.
    final latest = await keyring.latestProjectKey(projectId, rows);
    if (latest == null) return;
    final current = latest.version;
    final removed = await keyring.removalsOf(projectId);
    final certified = await _certified(projectId);
    if (keyring.isLegacy) {
      // Members from before certificates are taken as the cloud lists
      // them, this once.
      final listed = [
        for (final m in await directory.projectMembers(projectId))
          if (m.userId != _me &&
              !removed.contains(m.userId) &&
              !certified.containsKey(m.userId))
            m.userId,
      ];
      if (listed.isNotEmpty) {
        await _keys.certifyMembers(projectId, {
          for (final user in listed)
            user: await keyring.certifyMember(projectId, user, current),
        });
        for (final user in listed) {
          certified[user] = current;
        }
      }
    }
    // Someone holds the current key who may not: removed, left, never
    // certified for it, or with an account key since replaced.
    final departed = rows.any(
      (r) =>
          r.version == current &&
          r.userId != _me &&
          (certified[r.userId] ?? 0) < current,
    );
    final replaced = rows.any((r) => r.version == current && r.rekey);
    if (departed || replaced || removed.isNotEmpty) {
      final next = current + 1;
      final staying = [
        for (final MapEntry(key: user, value: version) in certified.entries)
          if (version >= current) user,
      ];
      if (staying.isNotEmpty) {
        await _keys.certifyMembers(projectId, {
          for (final user in staying)
            user: await keyring.certifyMember(projectId, user, next),
        });
      }
      try {
        await keyring.makeProjectKey(
          projectId,
          next,
          members: await _publicKeys(staying),
        );
      } on CloudConflict {
        // Another of the owner's devices made it.
      }
      await keyring.clearRemovals(projectId);
      _listed?[projectId] = next;
      forget(projectId: projectId);
      return;
    }
    // Each member certified gets every version up to theirs, sealed by
    // this account; a copy sealed by anyone else (the server, or this
    // account's key before it was replaced) is sealed again.
    final ownKey = keyring.publicKey!;
    final held = <(String, int), CloudProjectKey>{
      for (final r in rows) (r.userId, r.version): r,
    };
    final byVersion = <int, Map<String, String>>{};
    for (final MapEntry(key: user, value: upTo) in {
      ...certified,
      _me: current,
    }.entries) {
      String? publicKey = user == _me ? ownKey : null;
      for (var version = 1; version <= upTo && version <= current; version++) {
        final row = held[(user, version)];
        // This account's own versions are all there.
        if (row == null && user == _me) continue;
        final sender = row == null ? null : Sealing.senderOf(row.sealedKey);
        if (sender == ownKey) continue;
        publicKey ??= await keyring.trustedKeyOf(user);
        if (publicKey == null) break;
        // Sealed again by the member itself, after replacing its key.
        if (sender != null && sender == publicKey) continue;
        (byVersion[version] ??= {})[user] = publicKey;
      }
    }
    for (final MapEntry(key: version, value: given) in byVersion.entries) {
      await keyring.shareProjectKey(projectId, version, given);
    }
  }

  @override
  Future<void> memberAdded(String projectId, String userId) async {
    _requireUnlocked();
    await keyring.noteRemoval(projectId, userId, removed: false);
    final latest = await keyring.latestProjectKey(projectId);
    await _keys.certifyMembers(projectId, {
      userId: await keyring.certifyMember(
        projectId,
        userId,
        latest?.version ?? 1,
      ),
    });
    await tendProject(projectId);
  }

  @override
  Future<void> memberRemoved(String projectId, String userId) async {
    _requireUnlocked();
    if (userId == _me) return;
    await keyring.noteRemoval(projectId, userId);
    await tendProject(projectId);
  }

  /// Replaces the account key (see [Keyring.replaceAccountKey]), keeping
  /// the members of the account's projects certified.
  Future<String> replaceAccountKey() async {
    _requireUnlocked();
    final projects = await directory.projects();
    final members = <String, Map<String, int>>{};
    for (final p in projects) {
      if (p.role != CloudRole.owner || p.isDeleted) continue;
      final certified = await _certified(p.id);
      if (certified.isNotEmpty) members[p.id] = certified;
    }
    final code = await keyring.replaceAccountKey([
      for (final p in projects) p.id,
    ], members: members);
    return code;
  }

  static int _max(int a, int b) => a > b ? a : b;
}
