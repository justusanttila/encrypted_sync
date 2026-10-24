import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:encrypted_sync/crypto/content_cipher.dart';
import 'package:encrypted_sync/crypto/sealing.dart';

/// [secret] sealed to [recipient] the way blobs were before they named
/// their sealer (`SEAL1:`): an ephemeral agreement alone.
Future<String> sealLegacy(
  List<int> secret,
  String recipientPublicKey,
  List<int> aad,
) async {
  final recipient = Sealing.decodePublicKey(recipientPublicKey);
  final ephemeral = await X25519().newKeyPair();
  final ephemeralPublic = (await ephemeral.extractPublicKey()).bytes;
  final shared = await X25519().sharedSecretKey(
    keyPair: ephemeral,
    remotePublicKey: SimplePublicKey(recipient, type: KeyPairType.x25519),
  );
  final key = await Hkdf(hmac: Hmac.sha256(), outputLength: 32).deriveKey(
    secretKey: shared,
    nonce: [...ephemeralPublic, ...recipient],
    info: utf8.encode('slugger/seal/v1'),
  );
  final message = await ContentCipher.encrypt(
    secret,
    Uint8List.fromList(await key.extractBytes()),
    aad: aad,
  );
  return '${Sealing.legacyPrefix}${base64Encode([...ephemeralPublic, ...message])}';
}
