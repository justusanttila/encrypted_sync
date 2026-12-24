import 'dart:async';

import 'package:flutter/foundation.dart';

import '../cloud/cloud_services.dart';
import '../cloud/cloud_types.dart';
import '../crypto/crypto_failure.dart';
import '../crypto/encrypted_cloud.dart';
import '../crypto/key_vault.dart';
import '../crypto/keyring.dart';
import '../crypto/sealing.dart';

/// Writes down a failure with its cause.
typedef ErrorLogger =
    void Function(String message, {Object? error, StackTrace? stackTrace});

void _debugLog(String message, {Object? error, StackTrace? stackTrace}) =>
    debugPrint(error == null ? message : '$message: $error');

/// The signed-in account's keys on this device, as the screens see them:
/// whether the device is unlocked, the recovery code still to be saved,
/// other devices asking to be let in, and the security code people compare.
///
/// Each sync round starts with [refresh]. The first device of an account
/// makes the account key by itself (the user is then reminded to save the
/// recovery code until they confirm it); any later device asks the
/// account's other devices for it, and is unlocked when one approves it or
/// the recovery code is typed in. Until then scripts stay on this device,
/// readable as always, and the round reports them locked.
///
/// Each round also registers this device in the account's list of devices
/// (see [devices]), from which a device can be removed: one removed signs
/// out and forgets its keys when it hears of it.
///
/// The keys the encrypting wrappers use come from here too ([ContentKeys]),
/// for whichever account is signed in.
class AccountKeys extends ChangeNotifier implements ContentKeys {
  AccountKeys({
    required this.auth,
    required this.directory,
    required this.keyringFor,
    required this.projectOf,
    required this.platform,
    this.appVersion,
    this.tendEvery = const Duration(minutes: 10),
    this.approvalPoll = const Duration(seconds: 5),
    this.clock = DateTime.now,
    this.logError = _debugLog,
  });

  final CloudAuth auth;

  /// The cloud's own directory, not the encrypting one: for members, roles
  /// and key versions.
  final CloudDirectory directory;

  /// The keyring of an account on this device.
  final Keyring Function(String accountId) keyringFor;

  /// The project a script is in, as this device has it.
  final Future<String?> Function(String scriptId) projectOf;

  /// What kind of device this is, which names it in the account's list
  /// and to the device approving it.
  final DevicePlatform platform;

  /// The version of the app this device runs, noted in the account's list
  /// so it is plain which devices still run an old one.
  final String? appVersion;

  /// How often an owner's device hands project keys to members who lack
  /// them, and replaces a key a removed member held.
  final Duration tendEvery;

  /// How often a device waiting for approval looks for it between rounds,
  /// or null to look only at rounds.
  final Duration? approvalPoll;

  final DateTime Function() clock;

  /// Where failures to read or store the keys are written down, so the app
  /// can send them to its own log.
  final ErrorLogger logError;

  /// Called when this device was unlocked between rounds, so a round runs
  /// at once.
  VoidCallback? onUnlocked;

  Keyring? _keyring;
  KeyringContentKeys? _content;
  Timer? _poll;
  DateTime? _tendedAt;
  bool _disposed = false;

  /// Where this device stands, or null while signed out or not yet known.
  AccountKeyState? get state => _state;
  AccountKeyState? _state;

  /// Whether the keychain refused the account's key at the last look: the
  /// account's scripts can't open here, nor can a new account be shared
  /// with, until it takes it.
  bool get keychainFailed => _keychainFailed;
  bool _keychainFailed = false;

  /// Whether the user has typed the recovery code back in. True while
  /// unknown, so nothing nags before the cloud has said.
  bool get recoveryConfirmed => _recoveryConfirmed;
  bool _recoveryConfirmed = true;
  bool _recoveryChecked = false;

  /// The recovery code made on this device and not yet confirmed, to show
  /// again; null when another device made it (see [Keyring.keptRecoveryCode]).
  String? get keptRecoveryCode => _keptCode;
  String? _keptCode;

  /// The keyring, while this device is unlocked: for the app's relay
  /// (`RelayAccess`), whose key comes from the account key.
  Keyring? get unlockedKeyring =>
      _state == AccountKeyState.unlocked ? _keyring : null;

  /// The security code of the account key, once unlocked.
  String? get securityCode => _keyring?.fingerprint;

  /// While this device waits for approval: how far it got, null before it
  /// could ask.
  ApprovalStep? get approvalStep => _approval?.step;
  ApprovalProgress? _approval;

  /// While another device compares codes with this one: the code both show.
  String? get approvalCode => _approval?.code;

  /// Whether this device asked for approval since it started.
  bool _asked = false;

  /// The account's other devices asking to be let in.
  List<DeviceKeyRequest> get pendingDevices => _pending;
  List<DeviceKeyRequest> _pending = const [];

  /// The account's devices, this one among them, as last read.
  List<CloudDevice> get devices => _devices;
  List<CloudDevice> _devices = const [];

  /// This device's id, to tell it in [devices].
  String? get deviceId => _keyring?.deviceId;

  /// This device's name: its platform and, once registered, its number.
  String get deviceName =>
      _number == null ? platform.label : platform.nameOf(_number!);
  int? _number;

  /// The account key this device last registered its own key with.
  String? _registeredWith;

  /// Reads where the account's keys stand, as each round begins: unlocks
  /// with an approval that arrived, makes the account key on its first
  /// device, asks for approval on a new one, and on an owner's device now
  /// and then hands out project keys (without [tend], [tendIfDue] does
  /// that later). Never throws: a round goes on, and whatever needs the key
  /// reports locked.
  Future<void> refresh({bool tend = true}) async {
    final account = auth.account;
    if (account == null) {
      if (_keyring != null) {
        _clear();
        _notify();
      }
      return;
    }
    final keyring = _keyringOf(account);
    try {
      if (!await _register(keyring)) return;
      if (_state != AccountKeyState.unlocked || !await _keyStands(keyring)) {
        await _unlock(keyring);
      }
      if (_state == AccountKeyState.unlocked) {
        if (!_recoveryChecked) await _keyStands(keyring);
        _pending = await keyring.pendingDevices();
        _devices = await keyring.keys.devices();
        if (tend) await _tendIfDue();
        // Once unlocked, this device names its own key.
        if (_registeredWith != keyring.publicKey) await _register(keyring);
      }
      _keychainFailed = false;
    } on CloudUnavailable {
      // The round finds it offline too.
    } on KeychainUnavailable catch (error, stackTrace) {
      _keychainFailed = true;
      logError(
        'The keychain refused the account key',
        error: error,
        stackTrace: stackTrace,
      );
    } catch (error, stackTrace) {
      logError(
        'Reading the account keys failed',
        error: error,
        stackTrace: stackTrace,
      );
    }
    _notify();
  }

  /// Whether the account key here is still the cloud's, reading whether
  /// its recovery code was confirmed on the way. False once another device
  /// replaced it: [Keyring.load] then takes the new one.
  Future<bool> _keyStands(Keyring keyring) async {
    final cloud = await keyring.keys.accountKey();
    if (cloud == null || cloud.publicKey != keyring.publicKey) return false;
    _recoveryConfirmed = cloud.recoveryConfirmed;
    _keptCode = _recoveryConfirmed ? null : await keyring.keptRecoveryCode();
    _recoveryChecked = true;
    return true;
  }

  /// Registers this device in the account's list, or notes that it was
  /// seen, with its own key once unlocked. False when another device
  /// removed it: it then forgets the account's keys and signs out, at the
  /// first round after.
  Future<bool> _register(Keyring keyring) async {
    final identity = await keyring.deviceIdentity();
    final DeviceRegistration registration;
    try {
      registration = await keyring.keys.registerDevice(
        keyring.deviceId,
        platform,
        publicKey: identity?.publicKey,
        certificate: identity?.certificate,
        appVersion: appVersion,
      );
    } on CloudGone {
      await _removed(keyring);
      return false;
    } on CloudUnavailable {
      rethrow;
    } on CloudException catch (error, stackTrace) {
      // The list is no reason to keep the keys from working.
      logError(
        'Registering this device failed',
        error: error,
        stackTrace: stackTrace,
      );
      return true;
    }
    _number = registration.number;
    if (registration.revived) {
      // Removed before and signed in again: it starts over as a new device.
      await keyring.forget();
      _state = null;
      _asked = false;
      _registeredWith = null;
    } else {
      _registeredWith = keyring.publicKey;
    }
    return true;
  }

  Future<void> _removed(Keyring keyring) async {
    await keyring.forget();
    _clear();
    try {
      await auth.signOut();
    } on CloudException {
      // The sign-in was ended already.
    }
    _notify();
  }

  /// Forgets the keys of [account] on this device once the account is
  /// deleted: nothing it held is left in the keychain.
  Future<void> forgetAccount(CloudAccount account) async {
    await _keyringOf(account).forget();
    _clear();
    _notify();
  }

  /// Removes another of the account's devices from its list: its sign-in
  /// ends, and it forgets the account's keys when it hears of it.
  Future<void> removeDevice(CloudDevice device) async {
    final keyring = _keyring!;
    await keyring.keys.removeDevice(device.deviceId);
    _devices = [
      for (final d in _devices)
        if (d.deviceId != device.deviceId) d,
    ];
    _dropRequestOf(device.deviceId);
  }

  /// Removes [device] and replaces the account key, so what it kept can't
  /// open anything new; returns the new recovery code. The account's other
  /// devices take the new key at their next round, and each project gets a
  /// new key from its owner's device (this one's at once).
  Future<String> removeAndReplaceKeys(CloudDevice device) async {
    final keyring = _keyring!;
    try {
      await removeDevice(device);
    } on CloudNotFound {
      // Removed by a try that failed after: the keys are still to replace.
    }
    final code = await _content!.replaceAccountKey();
    _keptCode = code;
    _recoveryConfirmed = false;
    _registeredWith = keyring.publicKey;
    _notify();
    try {
      _tendedAt = null;
      await _tendIfDue();
      _devices = await keyring.keys.devices();
    } on CloudException catch (error, stackTrace) {
      // The next round makes the new project keys.
      logError(
        'Making new project keys failed',
        error: error,
        stackTrace: stackTrace,
      );
    }
    _notify();
    return code;
  }

  /// The keyring of [account], made when another account was signed in.
  Keyring _keyringOf(CloudAccount account) {
    final existing = _keyring;
    if (existing != null && existing.accountId == account.id) return existing;
    _clear();
    final keyring = _keyring = keyringFor(account.id);
    _content = KeyringContentKeys(
      keyring: keyring,
      directory: directory,
      projectOf: projectOf,
    );
    return keyring;
  }

  Future<void> _unlock(Keyring keyring) async {
    final had = keyring.publicKey;
    _state = await keyring.load();
    if (had != null && keyring.publicKey != had) {
      // Taken after another device replaced it, with a new recovery code.
      _recoveryChecked = false;
    }
    if (_state == AccountKeyState.needsSetUp) {
      try {
        _keptCode = await keyring.setUp();
        _recoveryConfirmed = false;
        _recoveryChecked = true;
        _state = AccountKeyState.unlocked;
      } on CloudConflict {
        // Another device made it a moment ago.
        _state = await keyring.load();
      }
    }
    if (_state != AccountKeyState.needsUnlock) return;
    if (!_asked) {
      await keyring.requestApproval(name: deviceName);
      _asked = true;
    }
    if (await _progress(keyring)) return;
    if (_state == AccountKeyState.needsUnlock) _startPolling();
  }

  /// The look at this device's request under way. A round and the timer
  /// between rounds can want one at once; both then get this one, as taking
  /// the answer clears the request, which a second look would take for a
  /// request turned away.
  (Keyring, Future<bool>)? _looking;

  /// Reads how far this device's request got; true once it is unlocked. A
  /// try the other device started over is made again with a new key.
  Future<bool> _progress(Keyring keyring) async {
    if (_looking case (final other, final look) when other == keyring) {
      return look;
    }
    final looking = _looking = (keyring, _look(keyring));
    try {
      return await looking.$2;
    } finally {
      if (_looking == looking) _looking = null;
    }
  }

  Future<bool> _look(Keyring keyring) async {
    // Signed out, or unlocked with the recovery code, meanwhile.
    bool settled() =>
        keyring != _keyring || _state != AccountKeyState.needsUnlock;
    var progress = await keyring.approvalProgress();
    if (settled()) return keyring == _keyring;
    if (progress.step == ApprovalStep.restart) {
      await keyring.requestApproval(name: deviceName, fresh: true);
      if (settled()) return keyring == _keyring;
      progress = const ApprovalProgress.waiting();
    }
    if (progress.step == ApprovalStep.unlocked) {
      _unlocked();
      return true;
    }
    _approval = progress;
    return false;
  }

  /// Asks again, with a new key, after another device turned this one away.
  Future<void> askAgain() async {
    final keyring = _keyring;
    if (keyring == null || _state != AccountKeyState.needsUnlock) return;
    await keyring.requestApproval(name: deviceName, fresh: true);
    _approval = const ApprovalProgress.waiting();
    _notify();
    _startPolling();
  }

  void _unlocked() {
    _state = AccountKeyState.unlocked;
    _approval = null;
    _poll?.cancel();
    _poll = null;
  }

  void _startPolling() {
    final every = approvalPoll;
    if (every == null || _poll != null) return;
    _lookFailed = false;
    _poll = Timer.periodic(every, (_) => unawaited(_checkApproval()));
  }

  /// Whether a look between rounds failed since the polling began, so the
  /// log isn't filled with one line every few seconds.
  bool _lookFailed = false;

  Future<void> _checkApproval() async {
    final keyring = _keyring;
    if (keyring == null || _state != AccountKeyState.needsUnlock) return;
    final (step, code) = (approvalStep, approvalCode);
    try {
      if (!await _progress(keyring)) {
        if (approvalStep != step || approvalCode != code) _notify();
        return;
      }
    } on CloudException {
      return;
    } catch (error, stackTrace) {
      // The keychain, or an answer that doesn't open. Looked at again, and
      // reported by the rounds.
      if (!_lookFailed) {
        logError(
          'Reading the approval failed',
          error: error,
          stackTrace: stackTrace,
        );
      }
      _lookFailed = true;
      return;
    }
    _notify();
    onUnlocked?.call();
  }

  /// Looks after the keys of the projects this account owns when that is
  /// due, as [refresh] does: for an app that refreshes without it, so what
  /// changed in the scripts comes first, and tends after. A failure is left
  /// for the next time.
  Future<void> tendIfDue() async {
    if (_state != AccountKeyState.unlocked || _content == null) return;
    try {
      await _tendIfDue();
    } on CloudUnavailable {
      // The next round tends.
    } catch (error, stackTrace) {
      logError(
        'Looking after the project keys failed',
        error: error,
        stackTrace: stackTrace,
      );
    }
  }

  Future<void> _tendIfDue() async {
    final now = clock();
    final last = _tendedAt;
    if (last != null && now.difference(last) < tendEvery) return;
    await _content!.tendProjects();
    _tendedAt = now;
  }

  /// Unlocks this device with the recovery code. False for a wrong code.
  Future<bool> recover(String code) async {
    final account = auth.account;
    if (account == null) return false;
    final keyring = _keyringOf(account);
    try {
      await keyring.recover(code);
    } on CryptoFailure {
      return false;
    } on CloudNotFound {
      return false;
    }
    _unlocked();
    try {
      // The code worked, so it was saved; the request is no longer needed.
      await keyring.keys.confirmRecovery();
      await keyring.keys.clearDeviceKey(keyring.deviceId);
    } on CloudException {
      // Asked again at the next round; the request expires by itself.
    }
    _recoveryConfirmed = true;
    _recoveryChecked = true;
    _notify();
    onUnlocked?.call();
    return true;
  }

  /// Checks [code] and records it as saved. False for a wrong code.
  Future<bool> confirmRecoveryCode(String code) async {
    final keyring = _keyring;
    if (keyring == null || !await keyring.confirmRecoveryCode(code)) {
      return false;
    }
    _recoveryConfirmed = true;
    _keptCode = null;
    _notify();
    return true;
  }

  /// Replaces the recovery code (the old one stops working) and returns the
  /// new one, which needs confirming.
  Future<String> newRecoveryCode() async {
    final code = await _keyring!.newRecoveryCode();
    _keptCode = code;
    _recoveryConfirmed = false;
    _notify();
    return code;
  }

  /// Starts comparing codes with [request]'s device; until it shows its
  /// code too, the requests are read again every [approvalPoll].
  Future<void> review(DeviceKeyRequest request) async {
    await _keyring!.review(request);
    _notify();
    final every = approvalPoll;
    if (every == null || _reviewPoll != null) return;
    _reviewPoll = Timer.periodic(every, (_) => unawaited(_readRequests()));
  }

  /// Whether this device started comparing codes with [request].
  bool isReviewing(DeviceKeyRequest request) =>
      _keyring?.isReviewing(request) ?? false;

  /// The code to compare with [request]'s device, once it showed it too.
  String? reviewCode(DeviceKeyRequest request) => _keyring?.reviewCode(request);

  Timer? _reviewPoll;

  Future<void> _readRequests() async {
    final keyring = _keyring;
    if (keyring == null || !_pending.any(keyring.isReviewing)) {
      _reviewPoll?.cancel();
      _reviewPoll = null;
      return;
    }
    try {
      final pending = await keyring.pendingDevices();
      if (keyring != _keyring) return;
      _pending = pending;
    } on CloudException {
      return;
    } catch (error, stackTrace) {
      logError(
        'Reading the waiting devices failed',
        error: error,
        stackTrace: stackTrace,
      );
      // Read again with the next round, or once another is reviewed.
      _reviewPoll?.cancel();
      _reviewPoll = null;
      return;
    }
    _notify();
  }

  /// Lets [request]'s device in, once both showed the same code.
  Future<void> approve(DeviceKeyRequest request) async {
    await _keyring!.approve(request);
    _dropRequest(request);
  }

  /// Turns [request]'s device away. It can ask again.
  Future<void> decline(DeviceKeyRequest request) async {
    await _keyring!.decline(request);
    _dropRequest(request);
  }

  void _dropRequest(DeviceKeyRequest request) =>
      _dropRequestOf(request.deviceId);

  void _dropRequestOf(String deviceId) {
    _pending = [
      for (final r in _pending)
        if (r.deviceId != deviceId) r,
    ];
    _notify();
  }

  /// [userId]'s account key as the cloud hands it out, for a member's row;
  /// null when they have none yet.
  Future<PersonKey?> keyOf(String userId) async {
    final keyring = _keyring;
    if (keyring == null) return null;
    final publicKey = await keyring.keys.publicKeyOf(userId);
    if (publicKey == null) return null;
    return PersonKey(
      userId: userId,
      publicKey: publicKey,
      changed: await keyring.keyChanged(userId, publicKey),
    );
  }

  /// Of [userIds], those whose security code changed since this device
  /// first saw it.
  Future<Set<String>> changedKeys(Iterable<String> userIds) async => {
    for (final userId in userIds)
      if ((await keyOf(userId))?.changed ?? false) userId,
  };

  /// Takes [key]'s new security code, checked with its owner, and hands
  /// them the keys they were held back from meanwhile.
  Future<void> acceptKey(PersonKey key) async {
    await _keyring!.acceptKey(key.userId, key.publicKey);
    _notify();
    if (_content?.isUnlocked ?? false) {
      try {
        await _content!.tendProjects();
      } on CloudException {
        // The next round does it.
      }
    }
  }

  void _clear() {
    _poll?.cancel();
    _poll = null;
    _keyring = null;
    _content = null;
    _state = null;
    _keychainFailed = false;
    _recoveryConfirmed = true;
    _recoveryChecked = false;
    _keptCode = null;
    _approval = null;
    _asked = false;
    _reviewPoll?.cancel();
    _reviewPoll = null;
    _pending = const [];
    _devices = const [];
    _tendedAt = null;
    _number = null;
    _registeredWith = null;
  }

  void _notify() {
    if (!_disposed) notifyListeners();
  }

  @override
  void dispose() {
    _disposed = true;
    _poll?.cancel();
    _reviewPoll?.cancel();
    super.dispose();
  }

  // ---- ContentKeys, for the signed-in account ------------------------------

  KeyringContentKeys get _keys =>
      _content ?? (throw const CloudLocked('Nobody is signed in here'));

  @override
  bool get isUnlocked => _content?.isUnlocked ?? false;

  @override
  Future<VersionedKey> projectWriteKey(String projectId) =>
      _keys.projectWriteKey(projectId);

  @override
  Future<Uint8List> projectReadKey(String projectId, int version) =>
      _keys.projectReadKey(projectId, version);

  @override
  Future<VersionedKey> scriptWriteKey(String scriptId) =>
      _keys.scriptWriteKey(scriptId);

  @override
  Future<Uint8List> scriptReadKey(String scriptId, int version) =>
      _keys.scriptReadKey(scriptId, version);

  @override
  Future<void> openScriptKeys(Map<String, int> wanted) async =>
      _content?.openScriptKeys(wanted);

  @override
  Future<void> scriptMoved(String scriptId, String projectId) =>
      _keys.scriptMoved(scriptId, projectId);

  @override
  void observe({
    Iterable<CloudProject> projects = const [],
    Iterable<CloudScript> scripts = const [],
  }) => _content?.observe(projects: projects, scripts: scripts);

  @override
  Future<void> tendProject(String projectId) => _keys.tendProject(projectId);

  @override
  Future<void> memberAdded(String projectId, String userId) =>
      _keys.memberAdded(projectId, userId);

  @override
  Future<void> memberRemoved(String projectId, String userId) =>
      _keys.memberRemoved(projectId, userId);
}

/// Someone's account key as the cloud hands it out, with its security code.
class PersonKey {
  const PersonKey({
    required this.userId,
    required this.publicKey,
    required this.changed,
  });

  final String userId;
  final String publicKey;

  /// It is not the key this device first saw for them: they replaced their
  /// keys, or the cloud swapped in one of its own. Nothing is shared with
  /// it or taken from it until the new code is checked and accepted.
  final bool changed;

  String get code => Sealing.fingerprint(publicKey);
}
