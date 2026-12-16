part of 'encrypted_cloud.dart';

/// Seals what an account has seen of a script with the script's key, as
/// [EncryptedFileStore] seals its files: the key version first, then the
/// ciphertext, bound to the script and the key version so one script's
/// record can't be passed off as another's.
class EncryptedSeenStore implements CloudSeenStore {
  EncryptedSeenStore(this.inner, this.keys);

  final CloudSeenStore inner;
  final ContentKeys keys;

  static Uint8List _aad(String scriptId, int keyVersion) =>
      ContentCipher.bind('seen', [scriptId, keyVersion]);

  @override
  Future<CloudSeen?> seenRecord(String scriptId) async {
    final seen = await inner.seenRecord(scriptId);
    if (seen == null) return null;
    final sealed = seen.record;
    if (sealed.length < 4 + ContentCipher.overhead) {
      throw const CryptoFailure('Damaged seen record');
    }
    final version = sealed.buffer.asByteData(sealed.offsetInBytes).getUint32(0);
    final key = await keys.scriptReadKey(scriptId, version);
    return CloudSeen(
      await ContentCipher.decrypt(
        Uint8List.sublistView(sealed, 4),
        key,
        aad: _aad(scriptId, version),
      ),
      seen.version,
    );
  }

  @override
  Future<int?> putSeen(
    String scriptId,
    Uint8List record, {
    required int over,
  }) async {
    final key = await keys.scriptWriteKey(scriptId);
    final sealed = await ContentCipher.encrypt(
      record,
      key.key,
      aad: _aad(scriptId, key.version),
    );
    return inner.putSeen(
      scriptId,
      Uint8List(4 + sealed.length)
        ..buffer.asByteData().setUint32(0, key.version)
        ..setRange(4, 4 + sealed.length, sealed),
      over: over,
    );
  }
}
