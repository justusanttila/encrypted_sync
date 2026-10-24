/// The keychain refused to read or keep a key: until it lets the app in,
/// the account's keys can't be kept on this device.
class KeychainUnavailable implements Exception {
  const KeychainUnavailable(this.reason);

  /// What the platform said, for the log.
  final String reason;

  @override
  String toString() => 'KeychainUnavailable: $reason';
}

/// Where a device keeps its private keys: the platform keychain, never the
/// app's database or files. Throws [KeychainUnavailable] when the keychain
/// refuses.
abstract interface class KeyVault {
  Future<String?> read(String name);
  Future<void> write(String name, String value);
  Future<void> delete(String name);
}
