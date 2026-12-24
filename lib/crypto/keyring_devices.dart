part of 'keyring.dart';

/// The account's devices: the account key pair, and approving a new device
/// with a code from one that already has it.
extension KeyringDevices on Keyring {
  /// This device's own key and its certificate, made with the account key
  /// so a device replacing that key can tell the account's devices from
  /// any the server made up. Null while locked.
  Future<({String publicKey, String certificate})?> deviceIdentity() async {
    final account = _account;
    if (account == null) return null;
    final pair = (await _identityPair(create: true))!;
    return (
      publicKey: pair.publicKey,
      certificate: await _certify(account, deviceId, pair.publicKey),
    );
  }

  /// Replaces the account key with a new one, after a device that had the
  /// old one was removed, and returns the new recovery code (which needs
  /// confirming again). The account's copies of the keys of [projectIds]
  /// are sealed again to the new key, and the account's other devices get
  /// it sealed to their own keys, to take at their next round ([load]). A
  /// device whose key isn't certified with the old account key (one the
  /// server could have made up, or one not unlocked since this build) is
  /// left out: it asks to be approved again. Each device kept gets the key
  /// sealed with the old one, which is how it knows the new key came from
  /// a device that had the old.
  ///
  /// [members] are those of the account's own projects certified with the
  /// old key, by project id, user id and key version: they are certified
  /// again with the new one (see [recertify]).
  ///
  /// The cloud may hold a newer key than this device: one made here by an
  /// earlier try whose reply was lost, or by another device since. That one
  /// is taken first, as the project keys are sealed to it by now and open
  /// with no other. [CloudConflict] when it can't be: this device then
  /// needs unlocking again.
  Future<String> replaceAccountKey(
    Iterable<String> projectIds, {
    Map<String, Map<String, int>> members = const {},
  }) async {
    if (members.isNotEmpty) {
      // Beside those an earlier replacement still has to certify.
      final pending = await _readJson(_recertifySlot);
      await _writeJson(_recertifySlot, {
        for (final projectId in {...pending.keys, ...members.keys})
          projectId: {
            ...?(pending[projectId] as Map?)?.cast<String, int>(),
            ...?members[projectId],
          },
      });
    }
    final now = await keys.accountKey();
    if (now != null &&
        now.publicKey != _requireAccount().publicKey &&
        !await _takeReplacedKey(now.publicKey, _requireAccount())) {
      throw const CloudConflict('Another device replaced the account key');
    }
    final old = _requireAccount();
    final next = await AccountKeyPair.generate();
    // Kept first, as in [setUp]: a reply lost after the cloud took the new
    // key must not lose its private half.
    await vault.write(_nextSlot, base64Encode(next.privateKey));
    final code = RecoveryCode.generate();
    final wrapped = await RecoveryCode.wrap(next.privateKey, code);
    final kept = <String, KeptDevice>{};
    for (final device in await keys.devices()) {
      final publicKey = device.publicKey;
      if (publicKey == null ||
          device.certificate !=
              await _certify(old, device.deviceId, publicKey)) {
        continue;
      }
      kept[device.deviceId] = (
        sealedKey: await Sealing.seal(
          next.privateKey,
          publicKey,
          from: old,
          aad: _replacedAad(device.deviceId, next.publicKey),
        ),
        certificate: await _certify(next, device.deviceId, publicKey),
      );
    }
    for (var attempt = 1; ; attempt++) {
      final copies = <(String, int), String>{};
      for (final projectId in projectIds) {
        final List<CloudProjectKey> rows;
        try {
          rows = await keys.projectKeys(projectId);
        } on CloudAccessDenied {
          continue;
        }
        for (final row in rows) {
          if (row.userId != accountId) continue;
          final Uint8List key;
          try {
            key = await _openProjectCopy(projectId, row, old);
          } on CryptoFailure {
            // Not one this account can trust: it goes back as it was,
            // never sealed again as if it were, and the owner's device
            // replaces it.
            copies[(projectId, row.version)] = row.sealedKey;
            continue;
          }
          copies[(projectId, row.version)] = await Sealing.seal(
            key,
            next.publicKey,
            from: next,
            aad: Keyring._projectAad(projectId, row.version),
          );
        }
      }
      try {
        await keys.replaceAccountKey(
          publicKey: next.publicKey,
          wrappedKey: wrapped,
          projectKeys: copies,
          devices: kept,
        );
        break;
      } on CloudConflict {
        // A copy was added meanwhile: seal them again.
        if (attempt == 3) rethrow;
      }
    }
    await vault.write(_accountSlot, base64Encode(next.privateKey));
    await vault.delete(_nextSlot);
    await vault.write(_codeSlot, code);
    _account = next;
    _owners.clear();
    try {
      await recertify();
    } on CloudException {
      // Kept for the next round.
    }
    return code;
  }

  /// Certifies again, with the account key now here, the members recorded
  /// by [replaceAccountKey].
  Future<void> recertify() async {
    final pending = await _readJson(_recertifySlot);
    if (pending.isEmpty) return;
    for (final MapEntry(key: projectId, value: members) in pending.entries) {
      final certificates = {
        for (final MapEntry(key: userId, value: version)
            in (members as Map).cast<String, int>().entries)
          userId: await certifyMember(projectId, userId, version),
      };
      try {
        await keys.certifyMembers(projectId, certificates);
      } on CloudAccessDenied {
        // No longer this account's project.
      } on CloudGone {
        // Deleted.
      }
    }
    await vault.delete(_recertifySlot);
  }

  /// Forgets the account's keys on this device, which another device
  /// removed: signing in again asks to be approved.
  Future<void> forget() async {
    for (final slot in [
      _accountSlot,
      _codeSlot,
      _deviceSlot,
      _nonceSlot,
      _offerSlot,
      _identitySlot,
      _nextSlot,
      _pinSlot,
      _sealedSlot,
      _versionsSlot,
      _removalsSlot,
      _recertifySlot,
      _contactsSlot,
    ]) {
      await vault.delete(slot);
    }
    _account = null;
    _projectKeys.clear();
    _scriptKeys.clear();
    _owners.clear();
    _offers.clear();
    _legacy = false;
  }

  /// Takes the account key [publicKey] that replaced [old], the one here:
  /// made on this device with the reply lost, or sealed with [old] to this
  /// device's own key by the device that made it. One sealed with any other
  /// key (the server's) is refused.
  Future<bool> _takeReplacedKey(String publicKey, AccountKeyPair old) async {
    final next = await vault.read(_nextSlot);
    if (next != null) {
      final pair = await AccountKeyPair.fromPrivateKey(base64Decode(next));
      if (pair.publicKey == publicKey) {
        // Kept where it belongs before it goes from here, as this may be
        // the only copy.
        await vault.write(_accountSlot, next);
        await vault.delete(_nextSlot);
        _account = pair;
        _legacy = await vault.read(_sealedSlot) == null;
        return true;
      }
      await vault.delete(_nextSlot);
    }
    final identity = await _identityPair(create: false);
    if (identity == null) return false;
    final mine = (await keys.devices())
        .where((d) => d.deviceId == deviceId)
        .firstOrNull;
    final sealed = mine?.sealedAccountKey;
    if (sealed == null || mine!.publicKey != identity.publicKey) return false;
    try {
      await _adopt(
        await Sealing.open(
          sealed,
          identity,
          from: [old.publicKey],
          aad: _replacedAad(deviceId, publicKey),
        ),
        publicKey,
      );
    } on CryptoFailure {
      return false;
    }
    return true;
  }

  /// [devicePublicKey], the key of device [device], certified with
  /// [account]'s key: an HMAC only a holder of the account key can make or
  /// check.
  Future<String> _certify(
    AccountKeyPair account,
    String device,
    String devicePublicKey,
  ) async {
    final key = sha256.convert([
      ...ContentCipher.bind('device-certificate', const []),
      ...account.privateKey,
    ]);
    final mac = Hmac(sha256, key.bytes).convert(
      ContentCipher.bind('device', [accountId, device, devicePublicKey]),
    );
    return 'DC1:${base64Encode(mac.bytes)}';
  }

  Future<AccountKeyPair?> _identityPair({required bool create}) async {
    final stored = await vault.read(_identitySlot);
    if (stored != null) {
      return AccountKeyPair.fromPrivateKey(base64Decode(stored));
    }
    if (!create) return null;
    final pair = await AccountKeyPair.generate();
    await vault.write(_identitySlot, base64Encode(pair.privateKey));
    return pair;
  }

  Uint8List _replacedAad(String device, String accountPublicKey) =>
      ContentCipher.bind('replaced-account-key', [
        accountId,
        device,
        accountPublicKey,
      ]);
}
