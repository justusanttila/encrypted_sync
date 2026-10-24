import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'content_cipher.dart';

/// The key an app's relay requests and replies are sealed with. It is made
/// from the app's account key, so every device the app approved has it
/// without storing anything, and a relay paired with the app gets it (and
/// nothing else) sealed to its own key. Replacing the account key replaces
/// it too, so a relay paired before has to be paired again.
abstract final class RelayKey {
  static final _salt = utf8.encode('slugger/relay-key/v1');

  /// [app]'s relay key, from its account's 32-byte private key.
  static Future<Uint8List> derive(
    List<int> accountPrivateKey,
    String app,
  ) async {
    final key = await Hkdf(hmac: Hmac.sha256(), outputLength: 32).deriveKey(
      secretKey: SecretKey(accountPrivateKey),
      nonce: _salt,
      info: utf8.encode(app),
    );
    return Uint8List.fromList(await key.extractBytes());
  }

  /// What the relay key is sealed to the relay with is bound to: the app,
  /// the account and the relay.
  static Uint8List pairingAad(String app, String accountId, String relayId) =>
      ContentCipher.bind('relay-key', [app, accountId, relayId]);
}
