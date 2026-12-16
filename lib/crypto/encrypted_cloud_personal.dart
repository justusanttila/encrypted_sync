part of 'encrypted_cloud.dart';

/// Seals an account's personal files with its personal key (see
/// [PersonalKey]), bound to the account, the project and the file's name,
/// so only the account's own devices read them. The cloud keeps names and
/// sizes, which the app makes so they say nothing of the content.
class EncryptedPersonalStore implements CloudPersonalStore {
  EncryptedPersonalStore(this.inner, this.keyring);

  final CloudPersonalStore inner;

  /// The signed-in account's keys while unlocked here; null while locked,
  /// when nothing personal goes up or comes down.
  final Keyring? Function() keyring;

  Keyring _unlocked() =>
      keyring() ?? (throw const CryptoFailure('The account key is locked'));

  @override
  Future<void> putPersonal(
    String projectId,
    String name,
    Uint8List bytes,
  ) async {
    final keys = _unlocked();
    final sealed = await ContentCipher.encrypt(
      bytes,
      await keys.personalKey(),
      aad: PersonalKey.aad(keys.accountId, projectId, name),
    );
    await inner.putPersonal(projectId, name, sealed);
  }

  /// Throws [CryptoFailure] for a file sealed with an account key since
  /// replaced, or not this account's.
  @override
  Future<Uint8List?> getPersonal(String projectId, String name) async {
    final keys = _unlocked();
    final sealed = await inner.getPersonal(projectId, name);
    if (sealed == null) return null;
    return ContentCipher.decrypt(
      sealed,
      await keys.personalKey(),
      aad: PersonalKey.aad(keys.accountId, projectId, name),
    );
  }

  @override
  Future<void> removePersonal(String projectId, String name) =>
      inner.removePersonal(projectId, name);

  @override
  Future<List<String>> listPersonal(String projectId, String folder) =>
      inner.listPersonal(projectId, folder);
}
