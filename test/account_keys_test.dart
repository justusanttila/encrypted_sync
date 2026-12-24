import 'dart:async';

import 'package:encrypted_sync/account/account_keys.dart';
import 'package:encrypted_sync/cloud/cloud_types.dart';
import 'package:encrypted_sync/crypto/crypto_failure.dart';
import 'package:encrypted_sync/crypto/keyring.dart';
import 'package:encrypted_sync/testing/fake_cloud.dart';
import 'package:encrypted_sync/testing/fake_keys.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  late FakeKeyServer keyServer;
  late FakeKeyStore laptopStore;
  late Keyring laptop;
  late String code;
  late _SlowStore store;
  late AccountKeys phone;
  late List<String> logged;

  setUp(() async {
    keyServer = FakeKeyServer();
    laptopStore = FakeKeyStore(keyServer, 'alice', session: 'laptop');
    laptop = Keyring(
      keys: laptopStore,
      vault: FakeKeyVault(),
      accountId: 'alice',
      deviceId: 'laptop',
    );
    await laptop.load();
    code = await laptop.setUp();

    logged = [];
    store = _SlowStore(keyServer, 'alice', session: 'phone');
    phone = AccountKeys(
      auth: FakeAuth(const CloudAccount(id: 'alice', email: 'a@example.com')),
      directory: KeyedCloud(FakeServer(), 'alice', keyServer),
      keyringFor: (accountId) => Keyring(
        keys: store,
        vault: FakeKeyVault(),
        accountId: accountId,
        deviceId: 'phone',
      ),
      projectOf: (_) async => null,
      platform: DevicePlatform.android,
      approvalPoll: const Duration(milliseconds: 20),
      logError: (message, {error, stackTrace}) => logged.add(message),
    );
    addTearDown(phone.dispose);
  });

  Future<DeviceKeyRequest> asking() async =>
      (await laptop.pendingDevices()).single;

  Future<void> until(bool Function() done) async {
    for (var i = 0; i < 200 && !done(); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
    expect(done(), isTrue);
  }

  test('an approval read by a round and between rounds at once unlocks, and '
      'nothing is asked again', () async {
    await phone.refresh();
    expect(phone.state, AccountKeyState.needsUnlock);
    await laptop.review(await asking());
    await until(() => phone.approvalCode != null);
    // The answer arrives while both a round and the timer look for it, and
    // one of them hears of it last.
    store.holding = true;
    await until(() => store.held.isNotEmpty);
    final round = phone.refresh();
    await Future<void>.delayed(const Duration(milliseconds: 60));
    await laptop.approve(await asking());
    store.holding = false;
    for (final look in List.of(store.held)) {
      look.complete();
      await Future<void>.delayed(const Duration(milliseconds: 60));
    }
    await round;
    await until(() => phone.state == AccountKeyState.unlocked);
    await Future<void>.delayed(const Duration(milliseconds: 60));
    expect(phone.state, AccountKeyState.unlocked);
    expect(phone.approvalStep, isNull);
    expect(keyServer.requests['alice'], isEmpty);
    expect(logged, isEmpty);
  });

  test('the recovery code typed in while the approval is looked for leaves '
      'no request behind', () async {
    await phone.refresh();
    store.holding = true;
    await until(() => store.held.isNotEmpty);
    expect(await phone.recover(code), isTrue);
    store.holding = false;
    for (final look in store.held) {
      look.complete();
    }
    await Future<void>.delayed(const Duration(milliseconds: 60));
    expect(phone.state, AccountKeyState.unlocked);
    expect(phone.approvalStep, isNull);
    expect(keyServer.requests['alice'], isEmpty);
  });

  test('a failure while waiting for approval is written down once, and the '
      'waiting goes on', () async {
    await phone.refresh();
    store.failure = const CryptoFailure('damaged');
    await until(() => logged.isNotEmpty);
    await Future<void>.delayed(const Duration(milliseconds: 100));
    expect(logged, hasLength(1));

    store.failure = null;
    await laptop.review(await asking());
    await until(() => phone.approvalCode != null);
    await laptop.approve(await asking());
    await until(() => phone.state == AccountKeyState.unlocked);
  });
}

/// A key store whose requests can be held back on their way, or fail.
class _SlowStore extends FakeKeyStore {
  _SlowStore(super.server, super.userId, {super.session});

  /// Whether to keep the reads of the requests waiting, in [held].
  bool holding = false;
  final held = <Completer<void>>[];
  Exception? failure;

  @override
  Future<List<DeviceKeyRequest>> deviceKeyRequests() async {
    if (failure case final failure?) throw failure;
    if (holding) {
      final look = Completer<void>();
      held.add(look);
      await look.future;
    }
    return super.deviceKeyRequests();
  }
}
