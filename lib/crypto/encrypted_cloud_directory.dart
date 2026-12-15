part of 'encrypted_cloud.dart';

/// A project's and script's titles encrypted: projects with the project's
/// key, scripts with the script's own (which goes with it when it moves).
/// A project or script whose title cannot be opened here is left out of
/// the listings, deleted ones aside, so a device never shows or keeps a
/// title it could not read; it appears once the key is here.
class EncryptedDirectory implements CloudDirectory {
  EncryptedDirectory(this.inner, this.keys);

  final CloudDirectory inner;
  final ContentKeys keys;

  static Uint8List _projectAad(String id, int version) =>
      ContentCipher.bind('project-title', [id, version]);

  static Uint8List _scriptAad(String id, int version) =>
      ContentCipher.bind('script-title', [id, version]);

  @override
  Future<List<CloudProject>> projects() async {
    final listed = <CloudProject>[];
    final projects = await inner.projects();
    keys.observe(projects: projects);
    for (final p in projects) {
      final title = p.isDeleted
          ? ''
          : await _open(
              p.title,
              (version) => keys.projectReadKey(p.id, version),
              (version) => _projectAad(p.id, version),
            );
      if (title == null) continue;
      listed.add(
        CloudProject(
          id: p.id,
          title: title,
          ownerId: p.ownerId,
          role: p.role,
          updatedAt: p.updatedAt,
          deletedAt: p.deletedAt,
          keyVersion: p.keyVersion,
        ),
      );
    }
    return listed;
  }

  @override
  Future<List<CloudScript>> scripts() async {
    final listed = <CloudScript>[];
    final scripts = await inner.scripts();
    keys.observe(scripts: scripts);
    // Each title opens with its script's own key: read them all at once.
    await keys.openScriptKeys({
      for (final s in scripts) s.id: ?SealedText.versionOf(s.title),
    });
    for (final s in scripts) {
      final opened = await _open(
        s.title,
        (version) => keys.scriptReadKey(s.id, version),
        (version) => _scriptAad(s.id, version),
      );
      // A deleted script is listed whatever its title, which says what was
      // last written there before the deletion (a story's deletion time).
      final title = s.isDeleted ? opened ?? '' : opened;
      if (title == null) continue;
      listed.add(
        CloudScript(
          id: s.id,
          title: title,
          projectId: s.projectId,
          role: s.role,
          lastPosition: s.lastPosition,
          updatedAt: s.updatedAt,
          deletedAt: s.deletedAt,
          keyVersion: s.keyVersion,
          resetPosition: s.resetPosition,
        ),
      );
    }
    return listed;
  }

  /// A title as written, or null when it cannot be read here. A title from
  /// before encryption reads as it is; an empty one is a project or script
  /// whose first device has not written its title yet.
  static Future<String?> _open(
    String title,
    Future<Uint8List> Function(int version) key,
    Uint8List Function(int version) aad,
  ) async {
    final version = SealedText.versionOf(title);
    if (version == null) return title.isEmpty ? null : title;
    return _orNull(() async => SealedText.open(title, await key(version), aad));
  }

  /// Claims the project with no title, makes its key, then writes the title
  /// encrypted. A device without the account key claims nothing.
  @override
  Future<void> claimProject(String id, String title) async {
    if (!keys.isUnlocked) {
      throw const CloudLocked('The account key is not on this device');
    }
    await inner.claimProject(id, '');
    await renameProject(id, title);
  }

  @override
  Future<void> addScript(
    String id,
    String projectId,
    String title, {
    bool production = false,
  }) async {
    if (!keys.isUnlocked) {
      throw const CloudLocked('The account key is not on this device');
    }
    await inner.addScript(id, projectId, '', production: production);
    await renameScript(id, title);
  }

  @override
  Future<void> renameProject(String id, String title) async {
    final key = await keys.projectWriteKey(id);
    await inner.renameProject(
      id,
      await SealedText.seal(title, key, (v) => _projectAad(id, v)),
    );
  }

  @override
  Future<void> renameScript(String id, String title) async {
    final key = await keys.scriptWriteKey(id);
    await inner.renameScript(
      id,
      await SealedText.seal(title, key, (v) => _scriptAad(id, v)),
    );
  }

  @override
  Future<void> moveScript(String id, String projectId) async {
    await inner.moveScript(id, projectId);
    await keys.scriptMoved(id, projectId);
  }

  @override
  Future<void> deleteProject(String id) => inner.deleteProject(id);

  @override
  Future<void> deleteScript(String id) => inner.deleteScript(id);

  @override
  Future<void> restoreScript(String id) => inner.restoreScript(id);

  /// Shares the project, certifies the new member with the owner's key,
  /// and gives them its keys when they have an account key already
  /// (otherwise the owner's device does once they have one; see
  /// [ContentKeys.tendProject]).
  @override
  Future<String> shareProject(String id, String email, CloudRole role) async {
    final userId = await inner.shareProject(id, email, role);
    await _orNull(() => keys.memberAdded(id, userId));
    return userId;
  }

  /// Takes the project back from [userId], and makes the project a new key
  /// that they never get. Should that fail, this device makes it later (see
  /// [ContentKeys.memberRemoved]).
  @override
  Future<void> revokeProject(String id, String userId) async {
    await inner.revokeProject(id, userId);
    await _orNull(() => keys.memberRemoved(id, userId));
  }

  @override
  Future<List<CloudMember>> projectMembers(String id) =>
      inner.projectMembers(id);

  @override
  Future<List<CloudPerson>> projectPeople(String id) => inner.projectPeople(id);

  @override
  Future<bool> hasProject(String id) => inner.hasProject(id);

  @override
  Future<String?> displayName() => inner.displayName();

  @override
  Future<void> setDisplayName(String name) => inner.setDisplayName(name);
}
