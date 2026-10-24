import 'dart:convert';

import 'package:crypto/crypto.dart' as crypto;

import 'content_cipher.dart';
import 'sealing.dart';

/// The six digits two devices compare to let a new one in (see the
/// migration `20261016130000_approval_code.sql`).
///
/// The new device commits to a random value before it sees the approving
/// device's, and reveals it only after. So neither device, nor a server
/// between them, can steer the digits: one swapping in its own key gets
/// matching codes one time in a million, and only once per try, since the
/// new device asks with a fresh key whenever a try is broken off. The code
/// also covers the account's public key as each device has it, so a server
/// showing the new device an account key of its own gets different digits
/// on the two screens too.
abstract final class ApprovalCode {
  /// A fresh random value, as either device adds it.
  static String nonce() => base64.encode(ContentCipher.randomBytes(32));

  /// What the new device commits to: a hash of its key and its value.
  static String commit(String publicKey, String deviceNonce) =>
      base64.encode(_hash('commit/v1', [publicKey], [deviceNonce]));

  /// Whether [deviceNonce] is the value [commitment] was made to.
  static bool opens(String commitment, String publicKey, String deviceNonce) =>
      commit(publicKey, deviceNonce) == commitment;

  /// The digits both devices show, as `123 456`: for the new device's
  /// [publicKey], the account's [accountKey] and both values.
  static String code(
    String publicKey,
    String deviceNonce,
    String approverNonce, {
    required String accountKey,
  }) {
    final digest = _hash(
      'code/v2',
      [publicKey, accountKey],
      [deviceNonce, approverNonce],
    );
    var value = 0;
    for (var i = 0; i < 5; i++) {
      value = (value << 8) | digest[i];
    }
    final digits = (value % 1000000).toString().padLeft(6, '0');
    return '${digits.substring(0, 3)} ${digits.substring(3)}';
  }

  static List<int> _hash(
    String what,
    List<String> publicKeys,
    List<String> nonces,
  ) => crypto.sha256.convert([
    ...utf8.encode('slugger/approval/$what:'),
    for (final key in publicKeys) ...Sealing.decodePublicKey(key),
    for (final nonce in nonces) ...base64.decode(nonce),
  ]).bytes;
}
