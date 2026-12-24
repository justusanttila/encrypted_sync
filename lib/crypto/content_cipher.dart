import 'dart:convert';
import 'dart:isolate';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'crypto_failure.dart';

/// Encrypts what Slugger stores in the cloud (batches, baselines, titles,
/// places and wrapped keys) so the server holds bytes it cannot read.
///
/// XChaCha20-Poly1305 with a random 24-byte nonce per message, so any number
/// of devices can write under one key without coordinating counters, and a
/// nonce never repeats in practice. Each message is bound to where it
/// belongs through the associated data ([bind]): a batch moved to another
/// script, replayed under another id or swapped with another is refused.
///
/// Layout: `[format 1B][nonce 24B][ciphertext][tag 16B]`. The format byte is
/// authenticated too.
class ContentCipher {
  ContentCipher._();

  static const int keyLength = 32;
  static const int _format = 1;
  static const int _nonceLength = 24;
  static const int _macLength = 16;

  /// The bytes encryption adds to a message.
  static const int overhead = 1 + _nonceLength + _macLength;

  static const String _textPrefix = 'E1:';

  static final _algorithm = Xchacha20.poly1305Aead();

  /// A fresh random key.
  static Uint8List newKey() => randomBytes(keyLength);

  /// From this size on a message is worked on in another isolate: a batch
  /// of a book's text would hold up a phone's screen for a few frames.
  static const int _large = 64 * 1024;

  static Future<Uint8List> encrypt(
    List<int> plain,
    List<int> key, {
    required List<int> aad,
  }) async {
    _checkKey(key);
    return plain.length < _large
        ? _encrypt(plain, key, aad)
        : Isolate.run(() => _encrypt(plain, key, aad));
  }

  static Future<Uint8List> _encrypt(
    List<int> plain,
    List<int> key,
    List<int> aad,
  ) async {
    final box = await _algorithm.encrypt(
      plain,
      secretKey: SecretKey(key),
      nonce: randomBytes(_nonceLength),
      aad: [_format, ...aad],
    );
    return Uint8List.fromList([
      _format,
      ...box.nonce,
      ...box.cipherText,
      ...box.mac.bytes,
    ]);
  }

  /// Throws [CryptoFailure] unless [sealed] was made by [encrypt] with this
  /// key and the same associated data.
  static Future<Uint8List> decrypt(
    List<int> sealed,
    List<int> key, {
    required List<int> aad,
  }) async {
    _checkKey(key);
    if (sealed.length < overhead || sealed[0] != _format) {
      throw const CryptoFailure('Not an encrypted message');
    }
    return sealed.length < _large
        ? _decrypt(sealed, key, aad)
        : Isolate.run(() => _decrypt(sealed, key, aad));
  }

  static Future<Uint8List> _decrypt(
    List<int> sealed,
    List<int> key,
    List<int> aad,
  ) async {
    try {
      final plain = await _algorithm.decrypt(
        SecretBox(
          sealed.sublist(1 + _nonceLength, sealed.length - _macLength),
          nonce: sealed.sublist(1, 1 + _nonceLength),
          mac: Mac(sealed.sublist(sealed.length - _macLength)),
        ),
        secretKey: SecretKey(key),
        aad: [_format, ...aad],
      );
      return Uint8List.fromList(plain);
    } on SecretBoxAuthenticationError {
      throw const CryptoFailure('Wrong key or altered message');
    }
  }

  /// [encrypt] for text kept in a text column, such as a title: `E1:` and
  /// base64.
  static Future<String> encryptText(
    String text,
    List<int> key, {
    required List<int> aad,
  }) async =>
      '$_textPrefix${base64Encode(await encrypt(utf8.encode(text), key, aad: aad))}';

  static Future<String> decryptText(
    String sealed,
    List<int> key, {
    required List<int> aad,
  }) async {
    if (!isEncryptedText(sealed)) {
      throw const CryptoFailure('Not encrypted text');
    }
    final Uint8List bytes;
    try {
      bytes = base64Decode(sealed.substring(_textPrefix.length));
    } on FormatException {
      throw const CryptoFailure('Damaged encrypted text');
    }
    final plain = await decrypt(bytes, key, aad: aad);
    try {
      return utf8.decode(plain);
    } on FormatException {
      throw const CryptoFailure('Damaged encrypted text');
    }
  }

  /// Whether [text] came from [encryptText], as opposed to a title written
  /// before encryption.
  static bool isEncryptedText(String text) => text.startsWith(_textPrefix);

  /// Associated data naming what a message is and where it belongs, e.g.
  /// `bind('batch', [scriptId, batchId, peerId, keyVersion])`. Each part is
  /// a string or an int and is length-prefixed, so no two different lists
  /// give the same bytes.
  static Uint8List bind(String purpose, List<Object?> parts) {
    final out = BytesBuilder(copy: false);
    void field(int tag, List<int> bytes) {
      out.addByte(tag);
      out.add(_uint32(bytes.length));
      out.add(bytes);
    }

    field(0, utf8.encode('slugger/$purpose/v1'));
    for (final part in parts) {
      switch (part) {
        case null:
          field(1, const []);
        case final String s:
          field(2, utf8.encode(s));
        case final int i:
          field(3, (ByteData(8)..setInt64(0, i)).buffer.asUint8List());
        default:
          throw ArgumentError.value(part, 'parts', 'must be String or int');
      }
    }
    return out.takeBytes();
  }

  static Uint8List randomBytes(int length) {
    final random = Random.secure();
    return Uint8List.fromList(
      List.generate(length, (_) => random.nextInt(256)),
    );
  }

  static Uint8List _uint32(int value) =>
      (ByteData(4)..setUint32(0, value)).buffer.asUint8List();

  static void _checkKey(List<int> key) {
    if (key.length != keyLength) {
      throw ArgumentError.value(key.length, 'key', 'must be 32 bytes');
    }
  }
}
