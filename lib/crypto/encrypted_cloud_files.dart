part of 'encrypted_cloud.dart';

/// Seals the files kept beside a script with the script's key, as
/// [EncryptedDocumentStore] seals its batches: the key version first, then
/// the ciphertext, bound to the script, the file's name and the key version
/// so a file can't be passed off as another. The cloud keeps sizes and
/// names, which the app makes so they say nothing of the content.
class EncryptedFileStore implements CloudFileStore {
  EncryptedFileStore(this.inner, this.keys);

  final CloudFileStore inner;
  final ContentKeys keys;

  static Uint8List _aad(String scriptId, String name, int keyVersion) =>
      ContentCipher.bind('file', [scriptId, name, keyVersion]);

  @override
  Future<void> putFile(String scriptId, String name, Uint8List bytes) async {
    final key = await keys.scriptWriteKey(scriptId);
    final sealed = await ContentCipher.encrypt(
      bytes,
      key.key,
      aad: _aad(scriptId, name, key.version),
    );
    await inner.putFile(
      scriptId,
      name,
      Uint8List(4 + sealed.length)
        ..buffer.asByteData().setUint32(0, key.version)
        ..setRange(4, 4 + sealed.length, sealed),
    );
  }

  @override
  Future<Uint8List?> getFile(String scriptId, String name) async {
    final sealed = await inner.getFile(scriptId, name);
    if (sealed == null) return null;
    if (sealed.length < 4 + ContentCipher.overhead) {
      throw const CryptoFailure('Damaged sealed file');
    }
    final version = sealed.buffer.asByteData(sealed.offsetInBytes).getUint32(0);
    final key = await keys.scriptReadKey(scriptId, version);
    return ContentCipher.decrypt(
      Uint8List.sublistView(sealed, 4),
      key,
      aad: _aad(scriptId, name, version),
    );
  }

  @override
  Future<void> removeFile(String scriptId, String name) =>
      inner.removeFile(scriptId, name);

  /// Names are not sealed: the app makes them say nothing of the content.
  @override
  Future<List<String>> listFiles(String scriptId, String folder) =>
      inner.listFiles(scriptId, folder);
}
