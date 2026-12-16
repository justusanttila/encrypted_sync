import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'content_cipher.dart';

/// The key an account's personal files are sealed with (its chats with an
/// app's assistant, say): made from the app's account key, so every device
/// the account approved has it and nobody else does, not even the people
/// it shares projects with. Replacing the account key replaces it too:
/// files sealed before can't be read after, and the devices send their own
/// copies again.
abstract final class PersonalKey {
  static final _salt = utf8.encode('slugger/personal-key/v1');

  /// [app]'s personal key, from its account's 32-byte private key.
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

  /// What a personal file is bound to: the account, the project and its
  /// name, so one can't be passed off as another.
  static Uint8List aad(String accountId, String projectId, String name) =>
      ContentCipher.bind('personal-file', [accountId, projectId, name]);
}
