import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart';

import 'content_cipher.dart';
import 'crypto_failure.dart';

/// An account's X25519 key pair. Project keys are sealed to its public
/// half; the private half stays in the device keychain and, wrapped under
/// the recovery code, on the server.
class AccountKeyPair {
  AccountKeyPair._(this._keyPair, this.privateKey, this.publicKeyBytes);

  final SimpleKeyPair _keyPair;

  /// The 32-byte private key, to keep in the keychain or wrap.
  final Uint8List privateKey;

  final Uint8List publicKeyBytes;

  /// The public key as stored and shared: `X25519:<base64>`.
  String get publicKey => Sealing.encodePublicKey(publicKeyBytes);

  static Future<AccountKeyPair> generate() =>
      fromPrivateKey(ContentCipher.newKey());

  static Future<AccountKeyPair> fromPrivateKey(List<int> privateKey) async {
    if (privateKey.length != 32) {
      throw const CryptoFailure('Not an account private key');
    }
    final keyPair = await X25519().newKeyPairFromSeed(privateKey);
    final publicKey = await keyPair.extractPublicKey();
    return AccountKeyPair._(
      keyPair,
      Uint8List.fromList(privateKey),
      Uint8List.fromList(publicKey.bytes),
    );
  }
}

/// Seals a secret (a project key) to an account's public key, so only that
/// account can open it and knows who sealed it, and gives the short code
/// people compare to know they see the same public key.
///
/// A sealed blob is `SEAL2:` and base64 of
/// `[sender public key 32B][ephemeral public key 32B][ContentCipher message]`.
/// Its key comes from two X25519 agreements with the recipient, one with a
/// fresh ephemeral key and one with the sender's own key, through
/// HKDF-SHA-256 over all three public keys. Only the sender's key (or the
/// recipient's) makes a blob that opens, so a recipient that names whom it
/// accepts a secret from ([open]'s `from`) can't be handed one by anyone
/// else, the server included.
///
/// `SEAL1:` blobs, from before, used the ephemeral agreement alone: anyone
/// could make one. They open only where the caller says it still takes
/// them.
class Sealing {
  Sealing._();

  static const String publicKeyPrefix = 'X25519:';
  static const String sealedPrefix = 'SEAL2:';
  static const String legacyPrefix = 'SEAL1:';

  static final _info = utf8.encode('slugger/seal/v2');
  static final _legacyInfo = utf8.encode('slugger/seal/v1');

  static String encodePublicKey(List<int> bytes) =>
      '$publicKeyPrefix${base64Encode(bytes)}';

  /// The 32 bytes of an `X25519:` public key; [CryptoFailure] for anything
  /// else.
  static Uint8List decodePublicKey(String publicKey) {
    if (!publicKey.startsWith(publicKeyPrefix)) {
      throw const CryptoFailure('Not an X25519 public key');
    }
    final Uint8List bytes;
    try {
      bytes = base64Decode(publicKey.substring(publicKeyPrefix.length));
    } on FormatException {
      throw const CryptoFailure('Not an X25519 public key');
    }
    if (bytes.length != 32) {
      throw const CryptoFailure('Not an X25519 public key');
    }
    return bytes;
  }

  /// Seals [secret] from [from] to [recipientPublicKey]. [aad] binds it to
  /// where it belongs (a project and key version), so the server cannot
  /// hand one project's sealed key out as another's.
  static Future<String> seal(
    List<int> secret,
    String recipientPublicKey, {
    required AccountKeyPair from,
    required List<int> aad,
  }) async {
    final recipient = decodePublicKey(recipientPublicKey);
    final ephemeral = await X25519().newKeyPair();
    final ephemeralPublic = (await ephemeral.extractPublicKey()).bytes;
    final key = await _derive(
      [
        await _agree(ephemeral, recipient),
        await _agree(from._keyPair, recipient),
      ],
      [...ephemeralPublic, ...recipient, ...from.publicKeyBytes],
      _info,
    );
    final message = await ContentCipher.encrypt(secret, key, aad: aad);
    return '$sealedPrefix'
        '${base64Encode([...from.publicKeyBytes, ...ephemeralPublic, ...message])}';
  }

  /// The public key a blob says it was sealed from, unchecked until it is
  /// opened; null for a blob that names none.
  static String? senderOf(String sealed) {
    if (!sealed.startsWith(sealedPrefix)) return null;
    try {
      final bytes = base64Decode(sealed.substring(sealedPrefix.length));
      if (bytes.length < 64) return null;
      return encodePublicKey(bytes.sublist(0, 32));
    } on FormatException {
      return null;
    }
  }

  /// Opens a blob [seal]ed to [keys] by one of the public keys in [from];
  /// [CryptoFailure] if it was sealed to another key, by anyone else, bound
  /// to something else, or altered. A `SEAL1:` blob, which can't say who
  /// made it, opens only with [legacy].
  static Future<Uint8List> open(
    String sealed,
    AccountKeyPair keys, {
    required Iterable<String> from,
    required List<int> aad,
    bool legacy = false,
  }) async {
    if (sealed.startsWith(legacyPrefix)) {
      if (!legacy) throw const CryptoFailure('Sealed by an unknown key');
      final bytes = _decode(sealed.substring(legacyPrefix.length), 32);
      final ephemeralPublic = bytes.sublist(0, 32);
      final key = await _derive(
        [await _agree(keys._keyPair, ephemeralPublic)],
        [...ephemeralPublic, ...keys.publicKeyBytes],
        _legacyInfo,
      );
      return ContentCipher.decrypt(bytes.sublist(32), key, aad: aad);
    }
    if (!sealed.startsWith(sealedPrefix)) {
      throw const CryptoFailure('Not a sealed secret');
    }
    final bytes = _decode(sealed.substring(sealedPrefix.length), 64);
    final senderPublic = bytes.sublist(0, 32);
    if (!from.contains(encodePublicKey(senderPublic))) {
      throw const CryptoFailure('Sealed by someone else');
    }
    final ephemeralPublic = bytes.sublist(32, 64);
    final key = await _derive(
      [
        await _agree(keys._keyPair, ephemeralPublic),
        await _agree(keys._keyPair, senderPublic),
      ],
      [...ephemeralPublic, ...keys.publicKeyBytes, ...senderPublic],
      _info,
    );
    return ContentCipher.decrypt(bytes.sublist(64), key, aad: aad);
  }

  static Uint8List _decode(String encoded, int keyBytes) {
    final Uint8List bytes;
    try {
      bytes = base64Decode(encoded);
    } on FormatException {
      throw const CryptoFailure('Damaged sealed secret');
    }
    if (bytes.length < keyBytes + ContentCipher.overhead) {
      throw const CryptoFailure('Damaged sealed secret');
    }
    return bytes;
  }

  /// A short code for a public key, for two people to compare on their
  /// screens: 24 digits in six groups of four, about 80 bits of the key's
  /// SHA-256.
  static String fingerprint(String publicKey) {
    final digest = crypto.sha256.convert([
      ...utf8.encode('slugger/fingerprint/v1:'),
      ...decodePublicKey(publicKey),
    ]).bytes;
    final groups = <String>[];
    for (var i = 0; i < 6; i++) {
      var value = 0;
      for (var j = 0; j < 5; j++) {
        value = (value << 8) | digest[i * 5 + j];
      }
      groups.add((value % 10000).toString().padLeft(4, '0'));
    }
    return groups.join(' ');
  }

  /// The X25519 agreement of [own] with [remotePublic].
  static Future<List<int>> _agree(
    SimpleKeyPair own,
    List<int> remotePublic,
  ) async {
    final shared = await X25519().sharedSecretKey(
      keyPair: own,
      remotePublicKey: SimplePublicKey(remotePublic, type: KeyPairType.x25519),
    );
    final bytes = await shared.extractBytes();
    // A low-order public key gives an all-zero secret anyone can compute.
    if (bytes.every((b) => b == 0)) {
      throw const CryptoFailure('Not an X25519 public key');
    }
    return bytes;
  }

  static Future<Uint8List> _derive(
    List<List<int>> secrets,
    List<int> publicKeys,
    List<int> info,
  ) async {
    final key = await Hkdf(hmac: Hmac.sha256(), outputLength: 32).deriveKey(
      secretKey: SecretKey([for (final s in secrets) ...s]),
      nonce: publicKeys,
      info: info,
    );
    return Uint8List.fromList(await key.extractBytes());
  }
}
