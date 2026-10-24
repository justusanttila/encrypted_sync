import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

/// The platform keychain, for the account's keys and the assistant's API
/// keys alike. On macOS it is the login keychain: the data protection
/// keychain only takes writes from an app signed with a keychain
/// entitlement, which a build without a developer account does not have,
/// and there every write failed.
const keychain = FlutterSecureStorage(
  mOptions: MacOsOptions(usesDataProtectionKeychain: false),
);

/// The one login keychain item that holds all of the app's keys on macOS
/// (see [BundledKeyVault]), named after the app in the keychain's prompt.
const keysKeychain = FlutterSecureStorage(
  mOptions: MacOsOptions(
    accountName: 'slugger',
    usesDataProtectionKeychain: false,
  ),
);

/// Where the app keeps its keys on this device: the account's and the
/// assistant's alike, so that on macOS they share the one item.
final KeyVault deviceVault = defaultTargetPlatform == TargetPlatform.macOS
    ? BundledKeyVault(
        bundle: SecureKeyVault(keysKeychain),
        legacy: SecureKeyVault(),
      )
    : SecureKeyVault();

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

/// The keychain (Keychain, Keystore, Credential Manager, libsecret).
class SecureKeyVault implements KeyVault {
  SecureKeyVault([this.storage = keychain]);

  final FlutterSecureStorage storage;

  @override
  Future<String?> read(String name) => _guard(() => storage.read(key: name));

  @override
  Future<void> write(String name, String value) =>
      _guard(() => storage.write(key: name, value: value));

  @override
  Future<void> delete(String name) => _guard(() => storage.delete(key: name));

  Future<T> _guard<T>(Future<T> Function() call) async {
    try {
      return await call();
    } on PlatformException catch (error) {
      throw KeychainUnavailable(error.message ?? error.code);
    }
  }
}

/// All the keys in one keychain item. A Mac build not signed by an Apple
/// developer is a stranger to the login keychain after every update, and
/// the keychain asks for the password once for each item the app reads:
/// with every key in its own item that was a long row of the same prompt,
/// with one item it is a single prompt.
///
/// Keys kept in their own items by earlier versions ([legacy]) move into the
/// bundle the first time they are asked for, and their old items go.
class BundledKeyVault implements KeyVault {
  BundledKeyVault({required this.bundle, required this.legacy});

  final KeyVault bundle;
  final KeyVault legacy;

  /// The bundle's name in [bundle].
  static const slot = 'keys';

  /// The bundle as last read or written, once the keychain has given it.
  Map<String, String>? _values;

  /// Names whose old item has been looked for since the app started.
  final _settled = <String>{};

  /// Each change rewrites the whole bundle, so they run one at a time: two
  /// at once would each write a bundle without the other's key.
  Future<void> _queue = Future.value();

  @override
  Future<String?> read(String name) =>
      _serial(() async => (await _settle(name))[name]);

  @override
  Future<void> write(String name, String value) => _serial(() async {
    final values = await _settle(name);
    await _keep({...values, name: value});
  });

  @override
  Future<void> delete(String name) => _serial(() async {
    final values = await _load();
    if (values.containsKey(name)) await _keep({...values}..remove(name));
    // An old item left behind would bring the key back at the next launch.
    await legacy.delete(name);
    _settled.add(name);
  });

  Future<T> _serial<T>(Future<T> Function() change) {
    final result = _queue.then((_) => change());
    _queue = result.then((_) {}, onError: (_) {});
    return result;
  }

  /// The bundle, with [name]'s key moved in from its old item if it has
  /// one. The bundle is written before the old item goes, so a key is never
  /// in neither.
  Future<Map<String, String>> _settle(String name) async {
    final values = await _load();
    if (_settled.contains(name) || values.containsKey(name)) return values;
    final old = await legacy.read(name);
    if (old != null) {
      await _keep({...values, name: old});
      try {
        await legacy.delete(name);
      } on KeychainUnavailable {
        // The bundle has it now and is read first; the old item is only
        // clutter.
      }
    }
    _settled.add(name);
    return _values!;
  }

  Future<Map<String, String>> _load() async {
    if (_values case final values?) return values;
    final stored = await bundle.read(slot);
    if (stored == null) return _values = {};
    try {
      return _values = (jsonDecode(stored) as Map).cast<String, String>();
    } on FormatException {
      // Writing over it would lose every key in it.
      throw const KeychainUnavailable('The kept keys could not be read');
    }
  }

  Future<void> _keep(Map<String, String> values) async {
    await bundle.write(slot, jsonEncode(values));
    _values = values;
  }
}
