import 'dart:convert';
import 'dart:typed_data';

import 'package:encrypted_sync/crypto/content_cipher.dart';
import 'package:encrypted_sync/crypto/crypto_failure.dart';
import 'package:encrypted_sync/crypto/recovery_code.dart';
import 'package:encrypted_sync/crypto/sealing.dart';
import 'package:encrypted_sync/testing/legacy_seal.dart';
import 'package:flutter_test/flutter_test.dart';

final _throwsFailure = throwsA(isA<CryptoFailure>());

void main() {
  group('ContentCipher', () {
    final key = ContentCipher.newKey();
    final aad = ContentCipher.bind('batch', ['script-1', 'batch-1', 7]);
    final plain = utf8.encode('INT. DINER - NIGHT');

    test('opens what it sealed, with the same key and binding', () async {
      final sealed = await ContentCipher.encrypt(plain, key, aad: aad);
      expect(sealed.length, plain.length + ContentCipher.overhead);
      expect(await ContentCipher.decrypt(sealed, key, aad: aad), plain);
    });

    test('a large message, worked on in another isolate, opens the same '
        'and fails the same', () async {
      final large = Uint8List.fromList([
        for (var i = 0; i < 200000; i++) i % 251,
      ]);
      final sealed = await ContentCipher.encrypt(large, key, aad: aad);
      expect(sealed.length, large.length + ContentCipher.overhead);
      expect(await ContentCipher.decrypt(sealed, key, aad: aad), large);
      await expectLater(
        ContentCipher.decrypt(sealed, ContentCipher.newKey(), aad: aad),
        _throwsFailure,
      );
    });

    test('never repeats a nonce for the same message', () async {
      final a = await ContentCipher.encrypt(plain, key, aad: aad);
      final b = await ContentCipher.encrypt(plain, key, aad: aad);
      expect(a.sublist(1, 25), isNot(b.sublist(1, 25)));
      expect(a, isNot(b));
    });

    test('refuses another key', () async {
      final sealed = await ContentCipher.encrypt(plain, key, aad: aad);
      expect(
        ContentCipher.decrypt(sealed, ContentCipher.newKey(), aad: aad),
        _throwsFailure,
      );
    });

    test('refuses a message moved to another script or batch', () async {
      final sealed = await ContentCipher.encrypt(plain, key, aad: aad);
      for (final other in [
        ContentCipher.bind('batch', ['script-2', 'batch-1', 7]),
        ContentCipher.bind('batch', ['script-1', 'batch-2', 7]),
        ContentCipher.bind('batch', ['script-1', 'batch-1', 8]),
        ContentCipher.bind('baseline', ['script-1', 'batch-1', 7]),
      ]) {
        expect(ContentCipher.decrypt(sealed, key, aad: other), _throwsFailure);
      }
    });

    test('refuses any altered byte and a cut message', () async {
      final sealed = await ContentCipher.encrypt(plain, key, aad: aad);
      for (var i = 0; i < sealed.length; i++) {
        final altered = Uint8List.fromList(sealed)..[i] ^= 1;
        expect(
          ContentCipher.decrypt(altered, key, aad: aad),
          _throwsFailure,
          reason: 'byte $i',
        );
      }
      expect(
        ContentCipher.decrypt(
          sealed.sublist(0, sealed.length - 1),
          key,
          aad: aad,
        ),
        _throwsFailure,
      );
      expect(
        ContentCipher.decrypt(sealed.sublist(0, 10), key, aad: aad),
        _throwsFailure,
      );
    });

    test('keeps titles as text', () async {
      final title = await ContentCipher.encryptText(
        'Night Shift',
        key,
        aad: aad,
      );
      expect(ContentCipher.isEncryptedText(title), isTrue);
      expect(title, isNot(contains('Night')));
      expect(ContentCipher.isEncryptedText('Night Shift'), isFalse);
      expect(
        await ContentCipher.decryptText(title, key, aad: aad),
        'Night Shift',
      );
      expect(
        ContentCipher.decryptText('Night Shift', key, aad: aad),
        _throwsFailure,
      );
      expect(
        ContentCipher.decryptText('E1:%%%', key, aad: aad),
        _throwsFailure,
      );
    });

    test('binds lists that read alike to different bytes', () {
      Uint8List b(List<Object?> parts) => ContentCipher.bind('t', parts);
      expect(b(['ab', 'c']), isNot(b(['a', 'bc'])));
      expect(b([null]), isNot(b([''])));
      expect(b(['1']), isNot(b([1])));
      expect(b([]), isNot(ContentCipher.bind('u', [])));
      expect(b(['a', 1]), b(['a', 1]));
      expect(() => b([1.5]), throwsArgumentError);
    });
  });

  group('Sealing', () {
    final aad = ContentCipher.bind('project-key', ['project-1', 1]);

    test('only the recipient opens a sealed key', () async {
      final alice = await AccountKeyPair.generate();
      final bob = await AccountKeyPair.generate();
      final secret = ContentCipher.newKey();
      final sealed = await Sealing.seal(
        secret,
        alice.publicKey,
        from: bob,
        aad: aad,
      );
      expect(sealed, startsWith(Sealing.sealedPrefix));
      expect(Sealing.senderOf(sealed), bob.publicKey);
      expect(
        await Sealing.open(sealed, alice, from: [bob.publicKey], aad: aad),
        secret,
      );
      expect(
        Sealing.open(sealed, bob, from: [bob.publicKey], aad: aad),
        _throwsFailure,
      );
    });

    test('a key sealed by anyone but whom it is taken from is refused, even '
        'when it names them', () async {
      final alice = await AccountKeyPair.generate();
      final owner = await AccountKeyPair.generate();
      final server = await AccountKeyPair.generate();
      final forged = await Sealing.seal(
        ContentCipher.newKey(),
        alice.publicKey,
        from: server,
        aad: aad,
      );
      expect(
        Sealing.open(forged, alice, from: [owner.publicKey], aad: aad),
        _throwsFailure,
      );
      // Swapping the owner's public key in for the sender's: the blob no
      // longer opens, since the owner's key never went into it.
      final bytes = base64Decode(forged.substring(Sealing.sealedPrefix.length))
        ..setRange(0, 32, owner.publicKeyBytes);
      expect(
        Sealing.open(
          '${Sealing.sealedPrefix}${base64Encode(bytes)}',
          alice,
          from: [owner.publicKey],
          aad: aad,
        ),
        _throwsFailure,
      );
    });

    test(
      'an old blob that names no sealer opens only where still taken',
      () async {
        final alice = await AccountKeyPair.generate();
        final secret = ContentCipher.newKey();
        final sealed = await sealLegacy(secret, alice.publicKey, aad);
        expect(Sealing.senderOf(sealed), isNull);
        expect(
          Sealing.open(sealed, alice, from: const [], aad: aad),
          _throwsFailure,
        );
        expect(
          await Sealing.open(
            sealed,
            alice,
            from: const [],
            aad: aad,
            legacy: true,
          ),
          secret,
        );
      },
    );

    test('a sealed key cannot be handed out as another project\'s', () async {
      final alice = await AccountKeyPair.generate();
      final sealed = await Sealing.seal(
        ContentCipher.newKey(),
        alice.publicKey,
        from: alice,
        aad: aad,
      );
      expect(
        Sealing.open(
          sealed,
          alice,
          from: [alice.publicKey],
          aad: ContentCipher.bind('project-key', ['project-2', 1]),
        ),
        _throwsFailure,
      );
    });

    test('the private key brings back the same key pair', () async {
      final alice = await AccountKeyPair.generate();
      final again = await AccountKeyPair.fromPrivateKey(alice.privateKey);
      expect(again.publicKey, alice.publicKey);
      final sealed = await Sealing.seal(
        [1, 2, 3],
        alice.publicKey,
        from: alice,
        aad: aad,
      );
      expect(
        await Sealing.open(sealed, again, from: [alice.publicKey], aad: aad),
        [1, 2, 3],
      );
    });

    test('refuses keys that are not X25519 public keys', () async {
      final alice = await AccountKeyPair.generate();
      expect(
        Sealing.seal([1], 'not a key', from: alice, aad: aad),
        _throwsFailure,
      );
      expect(
        Sealing.seal(
          [1],
          'X25519:${base64Encode([1, 2, 3])}',
          from: alice,
          aad: aad,
        ),
        _throwsFailure,
      );
      // A low-order point gives a shared secret of zeros.
      expect(
        Sealing.seal(
          [1],
          Sealing.encodePublicKey(List.filled(32, 0)),
          from: alice,
          aad: aad,
        ),
        _throwsFailure,
      );
    });

    test('refuses damaged blobs', () async {
      final alice = await AccountKeyPair.generate();
      final from = [alice.publicKey];
      for (final blob in [
        'SEAL2:%%',
        'SEAL2:${base64Encode([1, 2])}',
        'SEAL1:${base64Encode([1, 2])}',
        'other',
      ]) {
        expect(
          Sealing.open(blob, alice, from: from, aad: aad, legacy: true),
          _throwsFailure,
        );
      }
    });

    test('fingerprints are 24 digits that follow the key', () async {
      final alice = await AccountKeyPair.generate();
      final bob = await AccountKeyPair.generate();
      final print = Sealing.fingerprint(alice.publicKey);
      expect(print, matches(RegExp(r'^\d{4}( \d{4}){5}$')));
      expect(Sealing.fingerprint(alice.publicKey), print);
      expect(Sealing.fingerprint(bob.publicKey), isNot(print));
    });
  });

  group('RecoveryCode', () {
    test('codes are 12 Crockford characters in groups of four', () {
      final code = RecoveryCode.generate();
      expect(
        code,
        matches(RegExp(r'^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){2}$')),
      );
      expect(RecoveryCode.isWellFormed(code), isTrue);
      expect(RecoveryCode.generate(), isNot(code));
    });

    test('reads a code back however it was typed', () {
      expect(RecoveryCode.normalize(' ab0o-1il '), 'AB00111');
      expect(RecoveryCode.format('abcdefgh'), 'ABCD-EFGH');
      expect(RecoveryCode.isWellFormed('ABCD'), isFalse);
      expect(RecoveryCode.isWellFormed('${'A' * 23}U'), isFalse);
      expect(RecoveryCode.isWellFormed('${'A' * 11}U'), isFalse);
      // Codes made before they were shortened still read.
      expect(RecoveryCode.isWellFormed('A' * 24), isTrue);
      expect(RecoveryCode.isWellFormed('A' * 16), isFalse);
    });

    test('unwraps with the code, typed loosely', () async {
      final secret = ContentCipher.newKey();
      const code = 'K9XD-7Q2M-0000-1111-ABCD-EFGH';
      final blob = await RecoveryCode.wrap(
        secret,
        code,
        memoryKiB: 64,
        iterations: 1,
      );
      expect(blob, startsWith('RK1:'));
      expect(
        await RecoveryCode.unwrap(blob, 'k9xd 7q2m oooo iiii abcd efgh'),
        secret,
      );
      expect(
        RecoveryCode.unwrap(blob, 'K9XD-7Q2M-0000-1111-ABCD-EFGJ'),
        _throwsFailure,
      );
    });

    test('works at the default settings', () async {
      final secret = ContentCipher.newKey();
      final code = RecoveryCode.generate();
      final blob = await RecoveryCode.wrap(secret, code);
      expect(await RecoveryCode.unwrap(blob, code), secret);
    });

    test('refuses altered settings and forged ceilings', () async {
      final code = RecoveryCode.generate();
      final blob = await RecoveryCode.wrap(
        [1, 2, 3],
        code,
        memoryKiB: 64,
        iterations: 1,
      );
      final bytes = base64Decode(blob.substring(4));
      // Settings changed within the ceilings: authenticated, so refused.
      final slower = Uint8List.fromList(bytes)..[7] = 2;
      expect(
        RecoveryCode.unwrap('RK1:${base64Encode(slower)}', code),
        _throwsFailure,
      );
      // Settings past the ceilings: refused before any work.
      final huge = Uint8List.fromList(bytes)..[0] = 0x7f;
      expect(
        RecoveryCode.unwrap('RK1:${base64Encode(huge)}', code),
        _throwsFailure,
      );
      expect(RecoveryCode.unwrap('RK1:%%', code), _throwsFailure);
      expect(RecoveryCode.unwrap('PW1:abc', code), _throwsFailure);
    });
  });
}
