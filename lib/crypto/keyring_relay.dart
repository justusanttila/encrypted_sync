part of 'keyring.dart';

/// The app's side of the relay: the relay key, made from the account key,
/// and that key sealed to a relay the user approved.
extension KeyringRelay on Keyring {
  /// [app]'s relay key. Throws while locked.
  Future<Uint8List> relayKey(String app) =>
      RelayKey.derive(_requireAccount().privateKey, app);

  /// [app]'s relay key sealed with the account key to relay [relayId]'s
  /// [publicKey]. Throws while locked.
  Future<String> sealRelayKey(
    String app,
    String relayId,
    String publicKey,
  ) async {
    final account = _requireAccount();
    return Sealing.seal(
      await RelayKey.derive(account.privateKey, app),
      publicKey,
      from: account,
      aad: RelayKey.pairingAad(app, accountId, relayId),
    );
  }
}
