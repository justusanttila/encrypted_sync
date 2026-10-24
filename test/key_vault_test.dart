import 'package:encrypted_sync/crypto/key_vault.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  // A Mac build without a developer account can't write to the data
  // protection keychain: a new account's key was never kept, so it never
  // reached the cloud and nothing could be shared with it.
  test('on macOS the account key goes to the login keychain', () async {
    final calls = <MethodCall>[];
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          const MethodChannel('plugins.it_nomads.com/flutter_secure_storage'),
          (call) async {
            calls.add(call);
            return null;
          },
        );
    debugDefaultTargetPlatformOverride = TargetPlatform.macOS;
    try {
      await SecureKeyVault().write('account', 'private half');
    } finally {
      debugDefaultTargetPlatformOverride = null;
    }
    final options = (calls.single.arguments as Map)['options'] as Map;
    expect(options['usesDataProtectionKeychain'], 'false');
  });

  test('on macOS the keys share one login keychain item, named after the '
      'app', () async {
    final calls = <MethodCall>[];
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          const MethodChannel('plugins.it_nomads.com/flutter_secure_storage'),
          (call) async {
            calls.add(call);
            return null;
          },
        );
    debugDefaultTargetPlatformOverride = TargetPlatform.macOS;
    try {
      await SecureKeyVault(keysKeychain).write(BundledKeyVault.slot, '{}');
    } finally {
      debugDefaultTargetPlatformOverride = null;
    }
    final options = (calls.single.arguments as Map)['options'] as Map;
    expect(options['usesDataProtectionKeychain'], 'false');
    expect(options['accountName'], 'slugger');
  });

  // A Mac build without an Apple developer's signature is new to the login
  // keychain after every update, and the keychain asked for the password
  // once for each of the app's keys: a dozen prompts in a row.
  group('bundled keys', () {
    test('keys kept in their own items move into the one item', () async {
      final bundle = _CountingVault();
      final legacy = _CountingVault()
        ..values.addAll({'account': 'a', 'device': 'd'});
      final vault = BundledKeyVault(bundle: bundle, legacy: legacy);

      expect(await vault.read('account'), 'a');
      expect(await vault.read('device'), 'd');
      expect(legacy.values, isEmpty);
      expect(bundle.values.keys, [BundledKeyVault.slot]);
    });

    test('the next launch reads the keychain once for every key', () async {
      final bundle = _CountingVault();
      final legacy = _CountingVault()
        ..values.addAll({'account': 'a', 'device': 'd', 'ai': 'sk'});
      final first = BundledKeyVault(bundle: bundle, legacy: legacy);
      for (final name in ['account', 'device', 'ai']) {
        await first.read(name);
      }

      bundle.reads = legacy.reads = 0;
      final next = BundledKeyVault(bundle: bundle, legacy: legacy);
      expect(await next.read('account'), 'a');
      expect(await next.read('device'), 'd');
      expect(await next.read('ai'), 'sk');
      expect(bundle.reads, 1);
      expect(legacy.reads, 0);
    });

    test('a written key is there at the next launch', () async {
      final bundle = _CountingVault();
      final legacy = _CountingVault()..values['account'] = 'old';
      await BundledKeyVault(
        bundle: bundle,
        legacy: legacy,
      ).write('account', 'new');

      final next = BundledKeyVault(bundle: bundle, legacy: legacy);
      expect(await next.read('account'), 'new');
      expect(legacy.values, isEmpty);
    });

    test('a deleted key stays gone, old item and all', () async {
      final bundle = _CountingVault();
      final legacy = _CountingVault()..values['code'] = 'c';
      final vault = BundledKeyVault(bundle: bundle, legacy: legacy);
      await vault.write('account', 'a');
      await vault.delete('code');

      final next = BundledKeyVault(bundle: bundle, legacy: legacy);
      expect(await next.read('code'), isNull);
      expect(await next.read('account'), 'a');
    });

    test('keys written at once all stay', () async {
      final bundle = _CountingVault();
      final vault = BundledKeyVault(bundle: bundle, legacy: _CountingVault());
      await Future.wait([
        vault.write('account', 'a'),
        vault.write('device', 'd'),
        vault.write('ai', 'sk'),
      ]);

      final next = BundledKeyVault(bundle: bundle, legacy: _CountingVault());
      expect(await next.read('account'), 'a');
      expect(await next.read('device'), 'd');
      expect(await next.read('ai'), 'sk');
    });

    test('a refused keychain is told, and a try once it lets the app in '
        'reads the keys', () async {
      final bundle = _CountingVault()..refuse = true;
      final legacy = _CountingVault()..values['account'] = 'a';
      final vault = BundledKeyVault(bundle: bundle, legacy: legacy);
      await expectLater(
        vault.read('account'),
        throwsA(isA<KeychainUnavailable>()),
      );

      bundle.refuse = false;
      expect(await vault.read('account'), 'a');
    });

    test(
      'a bundle that cannot be made sense of is never written over',
      () async {
        final bundle = _CountingVault()
          ..values[BundledKeyVault.slot] = 'not json';
        final vault = BundledKeyVault(bundle: bundle, legacy: _CountingVault());
        await expectLater(
          vault.write('account', 'a'),
          throwsA(isA<KeychainUnavailable>()),
        );
        expect(bundle.values[BundledKeyVault.slot], 'not json');
      },
    );
  });
}

/// A keychain in memory that counts its reads.
class _CountingVault implements KeyVault {
  final values = <String, String>{};
  int reads = 0;
  bool refuse = false;

  @override
  Future<String?> read(String name) async {
    if (refuse) throw const KeychainUnavailable('refused');
    reads++;
    return values[name];
  }

  @override
  Future<void> write(String name, String value) async {
    if (refuse) throw const KeychainUnavailable('refused');
    values[name] = value;
  }

  @override
  Future<void> delete(String name) async => values.remove(name);
}
