part of 'keyring.dart';

/// The account's personal key (see [PersonalKey]).
extension KeyringPersonal on Keyring {
  /// This app's personal key. Throws while locked.
  Future<Uint8List> personalKey() =>
      PersonalKey.derive(_requireAccount().privateKey, app);
}
