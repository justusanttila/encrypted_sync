import 'dart:convert';
import 'dart:isolate';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:cryptography/dart.dart';

import 'content_cipher.dart';
import 'crypto_failure.dart';

/// The code a user saves at sign-up, which unlocks the account key on a
/// device with no other device at hand. The server keeps the account key
/// wrapped under it; opening that takes the code and a deliberately slow
/// Argon2id run per guess.
///
/// A wrapped key is `RK1:` and base64 of
/// `[memory KiB 4B][iterations 4B][parallelism 1B][salt 16B]`
/// `[ContentCipher message]`. The Argon2id settings travel with the blob,
/// so they can be raised later without breaking blobs already made.
class RecoveryCode {
  RecoveryCode._();

  static const String _prefix = 'RK1:';
  static const int _paramsLength = 9;
  static const int _saltLength = 16;

  /// 19 MiB with 2 passes is OWASP's lowest recommended Argon2id setting,
  /// and keeps a phone at a second or two.
  static const int defaultMemoryKiB = 19 * 1024;
  static const int defaultIterations = 2;
  static const int defaultParallelism = 1;

  // Ceilings on settings read back from a blob, so a forged blob cannot
  // make a device allocate gigabytes or run for hours.
  static const int _maxMemoryKiB = 256 * 1024;
  static const int _maxIterations = 16;
  static const int _maxParallelism = 8;

  /// Crockford base32: no I, L, O or U to misread.
  static const String _alphabet = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

  /// The length of a code made now: 60 random bits, which the slow Argon2id
  /// run per guess puts far out of reach of guessing even for whoever holds
  /// the wrapped key. Codes made before October 2026 have [oldLength]
  /// characters and still open their keys.
  static const int length = 12;
  static const int oldLength = 24;
  static const int groupLength = 4;

  /// A fresh code: [length] characters in groups of four, e.g.
  /// `7Q2M-K9XD-4HRT`.
  static String generate() {
    final random = Random.secure();
    return format(
      String.fromCharCodes(
        List.generate(
          length,
          (_) => _alphabet.codeUnitAt(random.nextInt(_alphabet.length)),
        ),
      ),
    );
  }

  /// A code as typed back in, reduced to its characters: case, spaces
  /// and dashes don't matter, and O, I and L read as 0, 1 and 1.
  static String normalize(String code) => code
      .toUpperCase()
      .replaceAll(RegExp(r'[\s-]'), '')
      .replaceAll('O', '0')
      .replaceAll(RegExp('[IL]'), '1');

  /// Whether [code] could be a recovery code, so a typo is caught before
  /// the slow unwrap.
  static bool isWellFormed(String code) {
    final normal = normalize(code);
    return (normal.length == length || normal.length == oldLength) &&
        normal.split('').every((c) => _alphabet.contains(c));
  }

  /// The code in groups of four, as shown and printed.
  static String format(String code) {
    final normal = normalize(code);
    return [
      for (var i = 0; i < normal.length; i += groupLength)
        normal.substring(i, min(i + groupLength, normal.length)),
    ].join('-');
  }

  static Future<String> wrap(
    List<int> secret,
    String code, {
    int memoryKiB = defaultMemoryKiB,
    int iterations = defaultIterations,
    int parallelism = defaultParallelism,
  }) async {
    final header = BytesBuilder()
      ..add(
        (ByteData(_paramsLength)
              ..setUint32(0, memoryKiB)
              ..setUint32(4, iterations)
              ..setUint8(8, parallelism))
            .buffer
            .asUint8List(),
      )
      ..add(ContentCipher.randomBytes(_saltLength));
    final headerBytes = header.takeBytes();
    final key = await _deriveKey(
      normalize(code),
      headerBytes.sublist(_paramsLength),
      memoryKiB: memoryKiB,
      iterations: iterations,
      parallelism: parallelism,
    );
    final message = await ContentCipher.encrypt(secret, key, aad: headerBytes);
    return '$_prefix${base64Encode([...headerBytes, ...message])}';
  }

  /// Throws [CryptoFailure] for a wrong code or a damaged blob; the two
  /// can't be told apart.
  static Future<Uint8List> unwrap(String blob, String code) async {
    if (!blob.startsWith(_prefix)) {
      throw const CryptoFailure('Not a recovery-wrapped key');
    }
    final Uint8List bytes;
    try {
      bytes = base64Decode(blob.substring(_prefix.length));
    } on FormatException {
      throw const CryptoFailure('Damaged recovery-wrapped key');
    }
    const headerLength = _paramsLength + _saltLength;
    if (bytes.length < headerLength + ContentCipher.overhead) {
      throw const CryptoFailure('Damaged recovery-wrapped key');
    }
    final params = ByteData.sublistView(bytes, 0, _paramsLength);
    final memoryKiB = params.getUint32(0);
    final iterations = params.getUint32(4);
    final parallelism = params.getUint8(8);
    if (parallelism < 1 ||
        parallelism > _maxParallelism ||
        iterations < 1 ||
        iterations > _maxIterations ||
        memoryKiB < 8 * parallelism ||
        memoryKiB > _maxMemoryKiB) {
      throw const CryptoFailure('Unsupported recovery settings');
    }
    final key = await _deriveKey(
      normalize(code),
      bytes.sublist(_paramsLength, headerLength),
      memoryKiB: memoryKiB,
      iterations: iterations,
      parallelism: parallelism,
    );
    return ContentCipher.decrypt(
      bytes.sublist(headerLength),
      key,
      aad: bytes.sublist(0, headerLength),
    );
  }

  /// Runs on another isolate: a second of Argon2id would otherwise freeze
  /// the screen asking for the code.
  static Future<Uint8List> _deriveKey(
    String code,
    Uint8List salt, {
    required int memoryKiB,
    required int iterations,
    required int parallelism,
  }) => Isolate.run(() async {
    final key = await DartArgon2id(
      parallelism: parallelism,
      memory: memoryKiB,
      iterations: iterations,
      hashLength: ContentCipher.keyLength,
    ).deriveKey(secretKey: SecretKey(utf8.encode(code)), nonce: salt);
    return Uint8List.fromList(await key.extractBytes());
  });
}
