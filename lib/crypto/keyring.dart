import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import '../cloud/cloud_services.dart';
import '../cloud/cloud_types.dart';
import 'approval_code.dart';
import 'content_cipher.dart';
import 'crypto_failure.dart';
import 'keyring_types.dart';
import 'personal_key.dart';
import 'recovery_code.dart';
import 'relay_key.dart';
import 'sealing.dart';
import 'vault.dart';

export 'keyring_types.dart';

part 'keyring_devices.dart';
part 'keyring_personal.dart';
part 'keyring_projects.dart';
part 'keyring_relay.dart';
part 'keyring_scripts.dart';

/// The keys of one signed-in account on this device: its account key, and
/// the project and script keys it opens. The cloud only ever sees them
/// sealed or wrapped (see [CloudKeyStore]); the account's private key lives
/// in the keychain ([KeyVault]).
class Keyring {
  Keyring({
    required this.keys,
    required this.vault,
    required this.accountId,
    required this.deviceId,
    this.app = 'slugger',
  });

  final CloudKeyStore keys;
  final KeyVault vault;
  final String accountId;
  final String deviceId;

  /// The app whose keys these are, which names their keychain slots. Each
  /// app has its own account key, and on desktops the apps can share one
  /// keychain. Slugger's slots were named before there was a second app, and
  /// keep their names.
  final String app;

  AccountKeyPair? _account;
  final _projectKeys = <(String, int), Uint8List>{};
  final _scriptKeys = <(String, int), Uint8List>{};

  /// Each project's owner and their public key, as the cloud gave them.
  final _owners = <String, ({String userId, String publicKey})?>{};

  /// The account key here is from before sealed copies said who made them
  /// (see [isLegacy]).
  bool _legacy = false;

  String get _accountSlot => '$app.account_key.$accountId';
  String get _deviceSlot => '$app.device_key.$accountId';
  String get _codeSlot => '$app.recovery_code.$accountId';

  /// The value this device committed to when asking for approval...
  String get _nonceSlot => '$app.device_nonce.$accountId';

  /// ...and the approving device's value it was revealed for.
  String get _offerSlot => '$app.device_offer.$accountId';

  /// ...and the account's public key as the cloud showed it then, which the
  /// code covers and the key taken must match.
  String get _pinSlot => '$app.account_pin.$accountId';

  /// This device's own key, once unlocked: a device replacing the account
  /// key seals the new one to it.
  String get _identitySlot => '$app.device_identity.$accountId';

  /// A new account key this device is replacing the old one with, until
  /// the cloud took it.
  String get _nextSlot => '$app.account_key_next.$accountId';

  /// Set once this device takes project keys only from their owner: on a
  /// device unlocked by this build, or once one from before moved its
  /// projects over (see [isLegacy]).
  String get _sealedSlot => '$app.seal_v2.$accountId';

  /// The newest version of each project's key this device has opened, so a
  /// cloud that hides a newer one isn't believed.
  String get _versionsSlot => '$app.project_versions.$accountId';

  /// Members this account's device removed whose project still needs a new
  /// key without them.
  String get _removalsSlot => '$app.removals.$accountId';

  /// Members certified with an account key since replaced, to certify again
  /// with the new one.
  String get _recertifySlot => '$app.recertify.$accountId';

  /// The account key of each person this device shares with, as it first
  /// saw it: a different one from the cloud isn't used until accepted.
  String get _contactsSlot => '$app.contacts.$accountId';

  /// Whether the account key is here.
  bool get isUnlocked => _account != null;

  /// The account's public key, once unlocked.
  String? get publicKey => _account?.publicKey;

  /// The code people compare to know they see this account's key.
  String? get fingerprint =>
      _account == null ? null : Sealing.fingerprint(_account!.publicKey);

  /// Loads the account key from the keychain and checks it against the
  /// cloud's. When another device replaced the key, this one takes the new
  /// key that device sealed to it with the old one. Otherwise (this device
  /// was left out, or the cloud is lying) it needs unlocking again, and
  /// keeps the key it has until then.
  Future<AccountKeyState> load() async {
    final cloud = await keys.accountKey();
    final stored = await vault.read(_accountSlot);
    if (stored != null) {
      final pair = await AccountKeyPair.fromPrivateKey(base64Decode(stored));
      if (cloud == null || cloud.publicKey == pair.publicKey) {
        _account = pair;
        _legacy = await vault.read(_sealedSlot) == null;
        if (cloud == null) return AccountKeyState.needsSetUp;
        return AccountKeyState.unlocked;
      }
      await vault.delete(_codeSlot);
      if (await _takeReplacedKey(cloud.publicKey, pair)) {
        return AccountKeyState.unlocked;
      }
      // Kept: the cloud saying the key changed is not proof that it did.
      // Approval or the recovery code replaces it.
    }
    _account = null;
    return cloud == null
        ? AccountKeyState.needsSetUp
        : AccountKeyState.needsUnlock;
  }

  /// Makes the account key on its first device and returns the recovery
  /// code to show the user. [CloudConflict] when another device made one
  /// first: this device then needs unlocking instead.
  Future<String> setUp() async {
    final pair = _account ?? await AccountKeyPair.generate();
    final code = RecoveryCode.generate();
    // Kept first: a reply lost after the cloud stored the key must not
    // lose the only copy of the private half.
    await vault.write(_accountSlot, base64Encode(pair.privateKey));
    _account = pair;
    try {
      await keys.putAccountKey(
        pair.publicKey,
        await RecoveryCode.wrap(pair.privateKey, code),
      );
    } on CloudConflict {
      await vault.delete(_accountSlot);
      _account = null;
      rethrow;
    }
    await _endLegacy();
    await vault.write(_codeSlot, code);
    return code;
  }

  /// The recovery code this device made, kept in the keychain beside the
  /// account key (which it opens anyway) until the user confirms they saved
  /// it, so the sheet can be shown again later. Null once confirmed, or
  /// when another device made the code.
  Future<String?> keptRecoveryCode() => vault.read(_codeSlot);

  /// Whether the user has typed the recovery code back in.
  Future<bool> recoveryConfirmed() async =>
      (await keys.accountKey())?.recoveryConfirmed ?? false;

  /// Checks [code] against the wrapped key the cloud keeps and, when it
  /// opens it, records the code as confirmed. False for a wrong code.
  Future<bool> confirmRecoveryCode(String code) async {
    final cloud = await keys.accountKey();
    if (cloud == null || !RecoveryCode.isWellFormed(code)) return false;
    try {
      await RecoveryCode.unwrap(cloud.wrappedKey, code);
    } on CryptoFailure {
      return false;
    }
    await keys.confirmRecovery();
    await vault.delete(_codeSlot);
    return true;
  }

  /// Replaces the recovery code, as when the old one was lost while a
  /// device still has the key. Returns the new code, which needs
  /// confirming again.
  Future<String> newRecoveryCode() async {
    final pair = _requireAccount();
    final code = RecoveryCode.generate();
    await keys.putAccountKey(
      pair.publicKey,
      await RecoveryCode.wrap(pair.privateKey, code),
    );
    await vault.write(_codeSlot, code);
    return code;
  }

  /// Unlocks this device with the recovery code. [CryptoFailure] for a
  /// wrong code.
  Future<void> recover(String code) async {
    final cloud = await keys.accountKey();
    if (cloud == null) throw const CloudNotFound('The account has no key');
    final privateKey = await RecoveryCode.unwrap(cloud.wrappedKey, code);
    await _adopt(privateKey, cloud.publicKey);
  }

  /// Asks the account's other devices for the key, committed to a value
  /// this device reveals once one of them starts comparing codes (see
  /// [ApprovalCode]). With [fresh], or when this device has no key to ask
  /// with yet, it asks with a new key and value.
  Future<void> requestApproval({String name = '', bool fresh = false}) async {
    if (fresh) {
      await vault.delete(_deviceSlot);
      await vault.delete(_nonceSlot);
      await vault.delete(_offerSlot);
      await vault.delete(_pinSlot);
    }
    final pair = (await _devicePair(create: true))!;
    var nonce = await vault.read(_nonceSlot);
    if (nonce == null) {
      nonce = ApprovalCode.nonce();
      await vault.delete(_offerSlot);
      await vault.delete(_pinSlot);
      await vault.write(_nonceSlot, nonce);
    }
    await keys.requestDeviceKey(
      deviceId,
      pair.publicKey,
      commitment: ApprovalCode.commit(pair.publicKey, nonce),
      name: name,
    );
  }

  /// Where this device's request stands, taking the account key once
  /// another device approved it. Once another device started comparing,
  /// this one reveals its value (only ever for that device's value) and
  /// both show the same code. An answer is taken only after that, and only
  /// a key sealed with the account key the code covered.
  Future<ApprovalProgress> approvalProgress() async {
    final pair = await _devicePair(create: false);
    final nonce = await vault.read(_nonceSlot);
    if (pair == null || nonce == null) return const ApprovalProgress.declined();
    final request = (await keys.deviceKeyRequests())
        .where((r) => r.deviceId == deviceId)
        .firstOrNull;
    if (request == null ||
        request.publicKey != pair.publicKey ||
        request.commitment != ApprovalCode.commit(pair.publicKey, nonce)) {
      return const ApprovalProgress.declined();
    }
    final offer = request.approverNonce;
    final fixed = await vault.read(_offerSlot);
    final pinned = await vault.read(_pinSlot);
    // Compared from a build before the code covered the account key.
    if (fixed != null && pinned == null) {
      return const ApprovalProgress.restart();
    }
    if (request.isAnswered) {
      // An answer before any code was shown here is nothing the user
      // approved: the server's, or a try already broken off.
      if (pinned == null) return const ApprovalProgress.restart();
      final privateKey = await Sealing.open(
        request.sealedKey!,
        pair,
        from: [pinned],
        aad: _deviceAad(deviceId),
      );
      await _adopt(privateKey, pinned);
      await keys.clearDeviceKey(deviceId);
      await vault.delete(_deviceSlot);
      await vault.delete(_nonceSlot);
      await vault.delete(_offerSlot);
      await vault.delete(_pinSlot);
      return const ApprovalProgress.unlocked();
    }
    if (offer == null) {
      // The value went out for an offer since taken back: that try is
      // over, and the next is made with a new key and value.
      if (fixed != null) return const ApprovalProgress.restart();
      return const ApprovalProgress.waiting();
    }
    if (fixed != null && fixed != offer) {
      return const ApprovalProgress.restart();
    }
    var accountKey = pinned;
    if (accountKey == null) {
      final cloud = await keys.accountKey();
      if (cloud == null) return const ApprovalProgress.waiting();
      accountKey = cloud.publicKey;
      await vault.write(_pinSlot, accountKey);
      await vault.write(_offerSlot, offer);
    }
    if (request.deviceNonce == null) {
      await keys.revealDeviceNonce(deviceId, pair.publicKey, offer, nonce);
    }
    return ApprovalProgress.comparing(
      ApprovalCode.code(pair.publicKey, nonce, offer, accountKey: accountKey),
    );
  }

  /// The account's other devices waiting for approval.
  Future<List<DeviceKeyRequest>> pendingDevices() async => [
    for (final request in await keys.deviceKeyRequests())
      if (request.deviceId != deviceId && !request.isAnswered) request,
  ];

  /// The values this device offered to compare codes with, by device and
  /// the key it asks with. Kept only while the app runs: after a restart,
  /// Review starts over.
  final _offers = <(String, String), String>{};

  /// Starts comparing codes with [request]'s device: offers a value of
  /// this device's own, which the code depends on.
  Future<void> review(DeviceKeyRequest request) async {
    final nonce = ApprovalCode.nonce();
    await keys.offerDeviceNonce(request.deviceId, request.publicKey, nonce);
    _offers[(request.deviceId, request.publicKey)] = nonce;
  }

  /// Whether this device started comparing codes with [request].
  bool isReviewing(DeviceKeyRequest request) =>
      _offers.containsKey((request.deviceId, request.publicKey));

  /// The code to compare with [request]'s device, once it revealed a
  /// value that opens its commitment and answers this device's offer;
  /// null until then.
  String? reviewCode(DeviceKeyRequest request) {
    final account = _account;
    final offer = _offers[(request.deviceId, request.publicKey)];
    final commitment = request.commitment;
    final revealed = request.deviceNonce;
    if (account == null ||
        offer == null ||
        commitment == null ||
        revealed == null ||
        request.approverNonce != offer ||
        !ApprovalCode.opens(commitment, request.publicKey, revealed)) {
      return null;
    }
    return ApprovalCode.code(
      request.publicKey,
      revealed,
      offer,
      accountKey: account.publicKey,
    );
  }

  /// Gives the account key to [request]'s device, after the user saw the
  /// same code on both and approved it here.
  Future<void> approve(DeviceKeyRequest request) async {
    if (reviewCode(request) == null) {
      throw StateError('No code was compared with this device');
    }
    final pair = _requireAccount();
    final sealed = await Sealing.seal(
      pair.privateKey,
      request.publicKey,
      from: pair,
      aad: _deviceAad(request.deviceId),
    );
    await keys.answerDeviceKey(request.deviceId, request.publicKey, sealed);
    _offers.remove((request.deviceId, request.publicKey));
  }

  Future<void> decline(DeviceKeyRequest request) async {
    _offers.remove((request.deviceId, request.publicKey));
    await keys.clearDeviceKey(request.deviceId);
  }

  // ---- Plumbing ------------------------------------------------------------

  static const _wrapPrefix = 'K1:';

  static Uint8List _decodeWrap(String wrapped) {
    if (!wrapped.startsWith(_wrapPrefix)) {
      throw const CryptoFailure('Not a wrapped script key');
    }
    try {
      return base64Decode(wrapped.substring(_wrapPrefix.length));
    } on FormatException {
      throw const CryptoFailure('Damaged wrapped script key');
    }
  }

  Future<Map<String, String>> _sealProjectKey(
    Uint8List key,
    String projectId,
    int version,
    Map<String, String> members,
  ) async => {
    for (final MapEntry(key: userId, value: publicKey) in members.entries)
      userId: await Sealing.seal(
        key,
        publicKey,
        from: _requireAccount(),
        aad: _projectAad(projectId, version),
      ),
  };

  /// Keeps [privateKey] as the account key once it matches the cloud's
  /// [publicKey], so a server handing out a key of its own is refused.
  Future<void> _adopt(Uint8List privateKey, String publicKey) async {
    final pair = await AccountKeyPair.fromPrivateKey(privateKey);
    if (pair.publicKey != publicKey) {
      throw const CryptoFailure('Not this account\'s key');
    }
    await vault.write(_accountSlot, base64Encode(pair.privateKey));
    _account = pair;
    await _endLegacy();
  }

  /// The key this device asks for the account key with, kept until it is
  /// answered.
  Future<AccountKeyPair?> _devicePair({required bool create}) async {
    final stored = await vault.read(_deviceSlot);
    if (stored != null) {
      return AccountKeyPair.fromPrivateKey(base64Decode(stored));
    }
    if (!create) return null;
    final pair = await AccountKeyPair.generate();
    await vault.write(_deviceSlot, base64Encode(pair.privateKey));
    return pair;
  }

  AccountKeyPair _requireAccount() {
    final pair = _account;
    if (pair == null) throw StateError('The account key is not unlocked');
    return pair;
  }

  Uint8List _deviceAad(String device) =>
      ContentCipher.bind('device-key', [accountId, device]);

  static Uint8List _projectAad(String projectId, int version) =>
      ContentCipher.bind('project-key', [projectId, version]);

  static Uint8List _scriptAad(
    String scriptId,
    int version,
    String projectId,
    int projectKeyVersion,
  ) => ContentCipher.bind('script-key', [
    scriptId,
    version,
    projectId,
    projectKeyVersion,
  ]);
}
