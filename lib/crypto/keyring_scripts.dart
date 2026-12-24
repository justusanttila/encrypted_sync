part of 'keyring.dart';

/// Script keys: each script's own key, wrapped in its project's key.
extension KeyringScripts on Keyring {
  /// Version [version] of a script's key, opened through any version of
  /// project [projectId]'s key this account holds (of any project's, without
  /// [projectId]); null while there is none it can open.
  Future<Uint8List?> scriptKey(
    String scriptId,
    int version, {
    String? projectId,
  }) async {
    final cached = _scriptKeys[(scriptId, version)];
    if (cached != null) return cached;
    return _openScriptKey(
      scriptId,
      version,
      await keys.scriptKeys(scriptId),
      projectId: projectId,
    );
  }

  /// Opens the script keys of [wanted], version by script id, that are not
  /// open here yet, reading their wraps in one request rather than one a
  /// script. Best effort: a key that can't be opened now is left for
  /// [scriptKey] to try again, and says why there.
  Future<void> openScriptKeys(Map<String, int> wanted) async {
    final missing = {
      for (final MapEntry(key: id, value: version) in wanted.entries)
        if (!_scriptKeys.containsKey((id, version))) id: version,
    };
    if (missing.isEmpty) return;
    final Map<String, List<CloudScriptKey>> wraps;
    try {
      wraps = await keys.scriptKeysOf(missing.keys);
    } on CloudException {
      return;
    }
    for (final MapEntry(key: id, value: version) in missing.entries) {
      try {
        await _openScriptKey(id, version, wraps[id] ?? const []);
      } on CloudException {
        continue;
      } on CryptoFailure {
        continue;
      }
    }
  }

  /// Version [version] of a script's key opened from [wraps], the wraps of
  /// its keys the cloud gave, and kept for this run. A wrap that doesn't
  /// open, damaged or made up, leaves the others to try; [CryptoFailure]
  /// when none of them does.
  Future<Uint8List?> _openScriptKey(
    String scriptId,
    int version,
    List<CloudScriptKey> wraps, {
    String? projectId,
  }) async {
    final usable =
        wraps
            .where(
              (k) =>
                  k.version == version &&
                  (projectId == null || k.projectId == projectId),
            )
            .toList()
          ..sort((a, b) => b.projectKeyVersion - a.projectKeyVersion);
    CryptoFailure? failure;
    for (final wrap in usable) {
      try {
        final projectKey = await this.projectKey(
          wrap.projectId,
          wrap.projectKeyVersion,
        );
        if (projectKey == null) continue;
        final key = await ContentCipher.decrypt(
          Keyring._decodeWrap(wrap.wrappedKey),
          projectKey,
          aad: Keyring._scriptAad(
            scriptId,
            version,
            wrap.projectId,
            wrap.projectKeyVersion,
          ),
        );
        return _scriptKeys[(scriptId, version)] = key;
      } on CloudAccessDenied {
        // A project this account is not in, as one the script moved from.
        continue;
      } on CryptoFailure catch (error) {
        failure ??= error;
      }
    }
    if (failure != null) throw failure;
    return null;
  }

  /// Starts version [version] of a script's key, wrapped under version
  /// [projectKeyVersion] of its project's key. [CloudConflict] when another
  /// device made it first; read it with [scriptKey] then.
  Future<VersionedKey> makeScriptKey(
    String scriptId,
    int version, {
    required String projectId,
    required int projectKeyVersion,
  }) async {
    final key = ContentCipher.newKey();
    await _putScriptKey(
      scriptId,
      version,
      key,
      projectId: projectId,
      projectKeyVersion: projectKeyVersion,
      isNew: true,
    );
    _scriptKeys[(scriptId, version)] = key;
    return VersionedKey(version, key);
  }

  /// Wraps version [version] of a script's key under version
  /// [projectKeyVersion] of [projectId]'s key: after the script moved
  /// there, or the project's key was rotated. [fromProjectId] is where the
  /// key can be opened now (any project it can, without it).
  Future<void> rewrapScriptKey(
    String scriptId,
    int version, {
    String? fromProjectId,
    required String projectId,
    required int projectKeyVersion,
  }) async {
    final key = await scriptKey(scriptId, version, projectId: fromProjectId);
    if (key == null) {
      throw CloudAccessDenied('No key $version for script $scriptId');
    }
    await _putScriptKey(
      scriptId,
      version,
      key,
      projectId: projectId,
      projectKeyVersion: projectKeyVersion,
      isNew: false,
    );
  }

  Future<void> _putScriptKey(
    String scriptId,
    int version,
    Uint8List key, {
    required String projectId,
    required int projectKeyVersion,
    required bool isNew,
  }) async {
    final projectKey = await this.projectKey(projectId, projectKeyVersion);
    if (projectKey == null) {
      throw CloudAccessDenied(
        'No key $projectKeyVersion for project $projectId',
      );
    }
    final wrapped = await ContentCipher.encrypt(
      key,
      projectKey,
      aad: Keyring._scriptAad(scriptId, version, projectId, projectKeyVersion),
    );
    await keys.putScriptKey(
      scriptId,
      version,
      projectKeyVersion,
      '${Keyring._wrapPrefix}${base64Encode(wrapped)}',
      isNew: isNew,
    );
  }
}
