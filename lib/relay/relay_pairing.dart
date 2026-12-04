import 'dart:convert';
import 'dart:typed_data';

import '../cloud/cloud_services.dart';
import '../cloud/cloud_types.dart';
import '../crypto/approval_code.dart';
import '../crypto/crypto_failure.dart';
import '../crypto/keyring.dart';
import '../crypto/relay_key.dart';
import '../crypto/sealing.dart';
import '../crypto/vault.dart';

/// The app's side of pairing a relay: the relays asking, comparing codes
/// with one, and giving it the app's relay key once the user saw the same
/// digits on both screens. It is the approval of a new device (see
/// [ApprovalCode]), but what the relay gets opens only relay messages.
class RelayApproval {
  RelayApproval(this.relay, this.keyring, {required this.app});

  final CloudRelay relay;
  final Keyring keyring;

  /// The app pairing, as the relay channel names it (`slugger`).
  final String app;

  /// The relays asking to be paired, and those paired, with whether each
  /// was paired under the account key the app has now. One paired before
  /// the key was replaced has to be paired again.
  Future<List<({RelayPairing pairing, bool current})>> relays() async => [
    for (final pairing in await relay.relayPairings(app))
      (
        pairing: pairing,
        current: pairing.isPaired && pairing.accountKey == keyring.publicKey,
      ),
  ];

  /// The values this device offered to compare codes with, by relay and
  /// the key it asks with. Kept only while the app runs.
  final _offers = <(String, String), String>{};

  /// Starts comparing codes with [pairing]'s relay.
  Future<void> review(RelayPairing pairing) async {
    final accountKey = keyring.publicKey;
    if (accountKey == null) throw StateError('The account key is locked');
    final nonce = ApprovalCode.nonce();
    await relay.offerRelayNonce(
      app,
      pairing.deviceId,
      pairing.publicKey,
      nonce,
      accountKey,
    );
    _offers[(pairing.deviceId, pairing.publicKey)] = nonce;
  }

  bool isReviewing(RelayPairing pairing) =>
      _offers.containsKey((pairing.deviceId, pairing.publicKey));

  /// The code to compare with [pairing]'s relay, once it revealed a value
  /// that opens its commitment and answers this device's offer.
  String? code(RelayPairing pairing) {
    final accountKey = keyring.publicKey;
    final offer = _offers[(pairing.deviceId, pairing.publicKey)];
    final revealed = pairing.deviceNonce;
    if (accountKey == null ||
        offer == null ||
        revealed == null ||
        pairing.approverNonce != offer ||
        pairing.accountKey != accountKey ||
        !ApprovalCode.opens(pairing.commitment, pairing.publicKey, revealed)) {
      return null;
    }
    return ApprovalCode.code(
      pairing.publicKey,
      revealed,
      offer,
      accountKey: accountKey,
    );
  }

  /// Gives the relay key to [pairing]'s relay, after the user saw the same
  /// code on both.
  Future<void> approve(RelayPairing pairing) async {
    if (code(pairing) == null) {
      throw StateError('No code was compared with this relay');
    }
    final sealed = await keyring.sealRelayKey(
      app,
      pairing.deviceId,
      pairing.publicKey,
    );
    await relay.answerRelayKey(
      app,
      pairing.deviceId,
      pairing.publicKey,
      sealed,
    );
    _offers.remove((pairing.deviceId, pairing.publicKey));
  }

  /// Declines a relay asking, or unpairs one.
  Future<void> remove(RelayPairing pairing) async {
    _offers.remove((pairing.deviceId, pairing.publicKey));
    await relay.clearRelayKey(app, pairing.deviceId);
  }
}

/// Where a relay's pairing with an app stands.
enum RelayEnrollmentState {
  /// Asked; no device of the app has started comparing codes.
  waiting,

  /// A device of the app is comparing: show the code.
  comparing,

  /// Paired: the relay has the app's relay key.
  paired,

  /// The try was broken off; ask again with a new key.
  restart,

  /// Declined or never asked.
  declined,
}

class RelayEnrollmentProgress {
  const RelayEnrollmentProgress(this.state, [this.code]);

  final RelayEnrollmentState state;

  /// The digits to compare, while [RelayEnrollmentState.comparing].
  final String? code;
}

/// The relay's side of pairing with an app: it asks with a key of its own,
/// committed to a value it reveals only once a device of the app offered
/// one, shows the code both screens share, and takes the relay key sealed
/// with the account key that code covered. It keeps the key in [vault].
class RelayEnrollment {
  RelayEnrollment(
    this.relay,
    this.vault, {
    required this.app,
    required this.accountId,
    required this.deviceId,
  });

  final CloudRelay relay;
  final KeyVault vault;
  final String app;
  final String accountId;
  final String deviceId;

  String get _slot => 'relay.$app.$accountId';
  String get _deviceSlot => '$_slot.device_key';
  String get _nonceSlot => '$_slot.nonce';
  String get _offerSlot => '$_slot.offer';
  String get _pinSlot => '$_slot.account_key';
  String get _keySlot => '$_slot.relay_key';

  /// The relay key, and the account key it was paired under; null before
  /// pairing.
  Future<({Uint8List key, String accountKey})?> key() async {
    final key = await vault.read(_keySlot);
    final accountKey = await vault.read(_pinSlot);
    if (key == null || accountKey == null) return null;
    return (key: base64Decode(key), accountKey: accountKey);
  }

  /// Asks to be paired. With [fresh], or when it has no key to ask with
  /// yet, it asks with a new key and value.
  Future<void> request({String name = '', bool fresh = false}) async {
    if (fresh) await _clear();
    final pair = await _devicePair(create: true);
    var nonce = await vault.read(_nonceSlot);
    if (nonce == null) {
      nonce = ApprovalCode.nonce();
      await vault.write(_nonceSlot, nonce);
    }
    await relay.requestRelayKey(
      app,
      deviceId,
      pair!.publicKey,
      commitment: ApprovalCode.commit(pair.publicKey, nonce),
      name: name,
    );
  }

  /// Where the pairing stands, taking the relay key once a device of the
  /// app approved. It reveals its value only for the first offer it saw,
  /// and takes only a key sealed with the account key the code covered.
  Future<RelayEnrollmentProgress> progress() async {
    final pairing = (await relay.relayPairings(app))
        .where((p) => p.deviceId == deviceId)
        .firstOrNull;
    if (await key() != null && await vault.read(_deviceSlot) == null) {
      // Paired here; unpaired since if the app took it back.
      if (pairing != null && pairing.isPaired) {
        return const RelayEnrollmentProgress(RelayEnrollmentState.paired);
      }
      await forget();
      return const RelayEnrollmentProgress(RelayEnrollmentState.declined);
    }
    final pair = await _devicePair(create: false);
    final nonce = await vault.read(_nonceSlot);
    if (pair == null || nonce == null) {
      return const RelayEnrollmentProgress(RelayEnrollmentState.declined);
    }
    if (pairing == null ||
        pairing.publicKey != pair.publicKey ||
        pairing.commitment != ApprovalCode.commit(pair.publicKey, nonce)) {
      return const RelayEnrollmentProgress(RelayEnrollmentState.declined);
    }
    final fixed = await vault.read(_offerSlot);
    final pinned = await vault.read(_pinSlot);
    if (pairing.isPaired) {
      if (fixed == null || pinned == null) {
        return const RelayEnrollmentProgress(RelayEnrollmentState.restart);
      }
      final Uint8List relayKey;
      try {
        relayKey = await Sealing.open(
          pairing.sealedKey!,
          pair,
          from: [pinned],
          aad: RelayKey.pairingAad(app, accountId, deviceId),
        );
      } on CryptoFailure {
        return const RelayEnrollmentProgress(RelayEnrollmentState.restart);
      }
      await vault.write(_keySlot, base64Encode(relayKey));
      await vault.delete(_deviceSlot);
      await vault.delete(_nonceSlot);
      await vault.delete(_offerSlot);
      return const RelayEnrollmentProgress(RelayEnrollmentState.paired);
    }
    final offer = pairing.approverNonce;
    final accountKey = pairing.accountKey;
    if (offer == null || accountKey == null) {
      if (fixed != null) {
        return const RelayEnrollmentProgress(RelayEnrollmentState.restart);
      }
      return const RelayEnrollmentProgress(RelayEnrollmentState.waiting);
    }
    if (fixed == null) {
      await vault.write(_offerSlot, offer);
      await vault.write(_pinSlot, accountKey);
    } else if (fixed != offer || pinned != accountKey) {
      return const RelayEnrollmentProgress(RelayEnrollmentState.restart);
    }
    if (pairing.deviceNonce == null) {
      await relay.revealRelayNonce(app, deviceId, pair.publicKey, offer, nonce);
    }
    return RelayEnrollmentProgress(
      RelayEnrollmentState.comparing,
      ApprovalCode.code(pair.publicKey, nonce, offer, accountKey: accountKey),
    );
  }

  /// Forgets the relay key and any pairing under way here; the cloud's
  /// record stays until [unpair].
  Future<void> forget() async {
    await _clear();
    await vault.delete(_keySlot);
  }

  /// Unpairs this relay from [app] in the cloud too.
  Future<void> unpair() async {
    await forget();
    await relay.clearRelayKey(app, deviceId);
  }

  Future<void> _clear() async {
    await vault.delete(_deviceSlot);
    await vault.delete(_nonceSlot);
    await vault.delete(_offerSlot);
    await vault.delete(_pinSlot);
  }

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
}
