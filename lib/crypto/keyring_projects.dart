part of 'keyring.dart';

/// Project keys, and the people and members a project's key is shared with.
extension KeyringProjects on Keyring {
  /// Whether this device unlocked before sealed copies said who sealed
  /// them: it still opens its own projects' old copies once, to seal them
  /// again (see `KeyringContentKeys.tendProject`), until [endLegacy].
  bool get isLegacy => _legacy;

  /// The account's projects are sealed the new way: old copies are refused
  /// from now on.
  Future<void> endLegacy() => _endLegacy();

  Future<void> _endLegacy() async {
    await vault.write(_sealedSlot, '1');
    _legacy = false;
  }

  /// Version [version] of a project's key, or null while nobody has sealed
  /// it to this account. [CryptoFailure] for a copy not sealed by the
  /// project's owner or this account. From [rows], the project's key rows
  /// as just read, when given.
  Future<Uint8List?> projectKey(
    String projectId,
    int version, [
    List<CloudProjectKey>? rows,
  ]) async {
    final cached = _projectKeys[(projectId, version)];
    if (cached != null) return cached;
    final pair = _requireAccount();
    final row = (rows ?? await keys.projectKeys(projectId))
        .where((k) => k.version == version && k.userId == accountId)
        .firstOrNull;
    if (row == null) return null;
    final key = await _openProjectCopy(projectId, row, pair);
    await _saw(projectId, version);
    return _projectKeys[(projectId, version)] = key;
  }

  /// The newest version of a project's key this account can open, from
  /// [rows] (read again without), or null when there is none. Copies that
  /// don't open, as one the server made up, are passed over.
  Future<VersionedKey?> latestProjectKey(
    String projectId, [
    List<CloudProjectKey>? rows,
  ]) async {
    final read = rows ?? await keys.projectKeys(projectId);
    final versions = [
      for (final row in read)
        if (row.userId == accountId) row.version,
    ]..sort((a, b) => b - a);
    for (final version in versions) {
      try {
        final key = await projectKey(projectId, version, read);
        if (key != null) return VersionedKey(version, key);
      } on CryptoFailure {
        continue;
      }
    }
    return null;
  }

  /// The newest version of a project's key this device ever opened or made
  /// (0 for none): one the cloud can't make it forget.
  Future<int> highestSeen(String projectId) async =>
      ((await _readJson(_versionsSlot))[projectId] as int?) ?? 0;

  Future<void> _saw(String projectId, int version) async {
    final seen = await _readJson(_versionsSlot);
    if (((seen[projectId] as int?) ?? 0) >= version) return;
    seen[projectId] = version;
    await _writeJson(_versionsSlot, seen);
  }

  /// Starts version [version] of a project's key (the owner, at first sync
  /// or after a member left), sealed to this account and to [members], by
  /// user id to public key. [CloudConflict] when another of the owner's
  /// devices made it first; read it with [projectKey] then.
  Future<Uint8List> makeProjectKey(
    String projectId,
    int version, {
    Map<String, String> members = const {},
  }) async {
    final pair = _requireAccount();
    final key = ContentCipher.newKey();
    await keys.putProjectKeys(
      projectId,
      version,
      await _sealProjectKey(key, projectId, version, {
        ...members,
        accountId: pair.publicKey,
      }),
      isNew: true,
    );
    await _saw(projectId, version);
    return _projectKeys[(projectId, version)] = key;
  }

  /// Hands version [version] of a project's key to [members], by user id
  /// to public key, who lack it or hold a copy to replace. Only copies from
  /// the project's owner are taken.
  Future<void> shareProjectKey(
    String projectId,
    int version,
    Map<String, String> members,
  ) async {
    if (members.isEmpty) return;
    final key = await projectKey(projectId, version);
    if (key == null) {
      throw CloudAccessDenied('No key $version for project $projectId');
    }
    await keys.putProjectKeys(
      projectId,
      version,
      await _sealProjectKey(key, projectId, version, members),
      isNew: false,
    );
  }

  /// The public key of [projectId]'s owner that copies are taken from: the
  /// one this device knows them by (see [trustedKeyOf]), or null while they
  /// have none.
  Future<String?> ownerKeyOf(String projectId) async {
    final owner = _owners.containsKey(projectId)
        ? _owners[projectId]
        : _owners[projectId] = await keys.projectOwnerKey(projectId);
    if (owner == null) return null;
    if (owner.userId == accountId) return owner.publicKey;
    // Copies sealed by the key this device knows the owner by still open
    // when the cloud gives another.
    return _knownKeyOf(owner.userId, owner.publicKey);
  }

  /// [userId]'s account key as the cloud gives it ([listed], read when not
  /// given), if it is the one this device knows them by. The first key
  /// seen for someone is kept; a different one later gives null, so
  /// nothing is sealed to it or taken from it until [acceptKey]. A person
  /// replacing their keys changes theirs; so would a cloud swapping in a
  /// key of its own.
  Future<String?> trustedKeyOf(String userId, [String? listed]) async {
    listed ??= await keys.publicKeyOf(userId);
    if (listed == null) return null;
    if (userId == accountId) return listed;
    return await _knownKeyOf(userId, listed) == listed ? listed : null;
  }

  /// The key this device knows [userId] by: the first one it saw, which
  /// [listed] becomes when there is none yet.
  Future<String> _knownKeyOf(String userId, String listed) async {
    final known = await _readJson(_contactsSlot);
    final pinned = known[userId] as String?;
    if (pinned != null) return pinned;
    known[userId] = listed;
    await _writeJson(_contactsSlot, known);
    return listed;
  }

  /// Whether the cloud now gives [listed] for [userId], a key different
  /// from the one this device knows them by.
  Future<bool> keyChanged(String userId, String listed) async {
    if (userId == accountId) return false;
    final pinned = (await _readJson(_contactsSlot))[userId] as String?;
    return pinned != null && pinned != listed;
  }

  /// Takes [publicKey] as [userId]'s account key from now on, once their
  /// new security code was checked with them.
  Future<void> acceptKey(String userId, String publicKey) async {
    final known = await _readJson(_contactsSlot);
    known[userId] = publicKey;
    await _writeJson(_contactsSlot, known);
  }

  /// Opens this account's copy [row] of a project's key with [pair]: one
  /// sealed by this account or by the project's owner. An old copy that
  /// names no sealer opens only on the owner's own device from before (see
  /// [isLegacy]), to be sealed again.
  Future<Uint8List> _openProjectCopy(
    String projectId,
    CloudProjectKey row,
    AccountKeyPair pair,
  ) async {
    final legacy = row.sealedKey.startsWith(Sealing.legacyPrefix);
    final sender = Sealing.senderOf(row.sealedKey);
    final from = {pair.publicKey};
    String? owner;
    if (legacy || (sender != null && sender != pair.publicKey)) {
      owner = await ownerKeyOf(projectId);
      if (owner != null) from.add(owner);
    }
    return Sealing.open(
      row.sealedKey,
      pair,
      from: from,
      aad: Keyring._projectAad(projectId, row.version),
      legacy: legacy && _legacy && owner == pair.publicKey,
    );
  }

  /// The owner's certificate that [userId] is in project [projectId] and
  /// may hold its keys up to version [version]. An HMAC with a key from the
  /// owner's account key, so only the owner's devices make or check one: a
  /// member the server adds by itself has none, and one removed has none
  /// for the versions made after.
  Future<String> certifyMember(
    String projectId,
    String userId,
    int version,
  ) async {
    final account = _requireAccount();
    final key = sha256.convert([
      ...ContentCipher.bind('member-certificate', const []),
      ...account.privateKey,
    ]);
    final mac = Hmac(sha256, key.bytes).convert(
      ContentCipher.bind('member', [accountId, projectId, userId, version]),
    );
    return 'MC1:$version:${base64Encode(mac.bytes)}';
  }

  static final _certificate = RegExp(r'^MC1:(\d{1,9}):');

  /// The key version up to which [member] of this account's project
  /// [projectId] is certified, or null when they have no certificate this
  /// account made.
  Future<int?> certifiedVersion(String projectId, CloudMember member) async {
    final certificate = member.certificate;
    if (certificate == null) return null;
    final match = _certificate.firstMatch(certificate);
    if (match == null) return null;
    final version = int.parse(match.group(1)!);
    final expected = await certifyMember(projectId, member.userId, version);
    return expected == certificate ? version : null;
  }

  /// The members of [projectId] this account's device removed, until the
  /// project has a key they never got.
  Future<Set<String>> removalsOf(String projectId) async => {
    ...(((await _readJson(_removalsSlot))[projectId] as List?) ?? const [])
        .cast<String>(),
  };

  /// Records that [userId] was removed from [projectId] ([removed]) or let
  /// back in.
  Future<void> noteRemoval(
    String projectId,
    String userId, {
    bool removed = true,
  }) async {
    final all = await _readJson(_removalsSlot);
    final users = {...await removalsOf(projectId)};
    removed ? users.add(userId) : users.remove(userId);
    users.isEmpty ? all.remove(projectId) : all[projectId] = users.toList();
    await _writeJson(_removalsSlot, all);
  }

  /// The project has a key [removalsOf] never got.
  Future<void> clearRemovals(String projectId) async {
    final all = await _readJson(_removalsSlot);
    if (all.remove(projectId) != null) await _writeJson(_removalsSlot, all);
  }

  Future<Map<String, dynamic>> _readJson(String slot) async {
    final stored = await vault.read(slot);
    if (stored == null) return {};
    try {
      return (jsonDecode(stored) as Map).cast<String, dynamic>();
    } on FormatException {
      return {};
    }
  }

  Future<void> _writeJson(String slot, Map<String, dynamic> value) =>
      vault.write(slot, jsonEncode(value));
}
