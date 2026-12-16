import 'dart:convert';
import 'dart:typed_data';

import 'package:encrypted_sync/cloud/cloud_types.dart';
import 'package:encrypted_sync/crypto/crypto_failure.dart';
import 'package:encrypted_sync/crypto/encrypted_cloud.dart';
import 'package:encrypted_sync/crypto/keyring.dart';
import 'package:encrypted_sync/testing/fake_cloud.dart';
import 'package:encrypted_sync/testing/fake_keys.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  late FakeServer server;
  late FakeKeyServer keyServer;
  const project = 'library';
  final chat = Uint8List.fromList(utf8.encode('{"title":"Act two notes"}'));

  setUp(() async {
    server = FakeServer();
    keyServer = FakeKeyServer();
    await FakeCloud(server, 'alice').claimProject(project, 'Library');
  });

  Future<Keyring> unlocked(String account, FakeKeyVault vault) async {
    final keyring = Keyring(
      keys: FakeKeyStore(keyServer, account),
      vault: vault,
      accountId: account,
      deviceId: '$account-device',
    );
    if (await keyring.load() == AccountKeyState.needsSetUp) {
      await keyring.setUp();
    }
    return keyring;
  }

  test(
    'a personal file goes up sealed and opens on the same account',
    () async {
      final vault = FakeKeyVault();
      final phone = await unlocked('alice', vault);
      final store = EncryptedPersonalStore(
        FakeCloud(server, 'alice'),
        () => phone,
      );
      await store.putPersonal(project, 'chats/c1', chat);

      final stored = server.personal['alice/$project/chats/c1']!;
      expect(utf8.decode(stored, allowMalformed: true), isNot(contains('Act')));

      // Another device of the account has the same account key.
      final laptop = await unlocked('alice', vault);
      final there = EncryptedPersonalStore(
        FakeCloud(server, 'alice'),
        () => laptop,
      );
      expect(await there.getPersonal(project, 'chats/c1'), chat);
      expect(await there.listPersonal(project, 'chats'), ['c1']);

      await there.putPersonal(project, 'chats/c1', Uint8List.fromList([1]));
      expect(await store.getPersonal(project, 'chats/c1'), [1]);
    },
  );

  test("someone sharing the project sees none of another's files", () async {
    final alice = await unlocked('alice', FakeKeyVault());
    await EncryptedPersonalStore(
      FakeCloud(server, 'alice'),
      () => alice,
    ).putPersonal(project, 'chats/c1', chat);

    final bob = await unlocked('bob', FakeKeyVault());
    final bobs = EncryptedPersonalStore(FakeCloud(server, 'bob'), () => bob);
    expect(await bobs.getPersonal(project, 'chats/c1'), isNull);
    expect(await bobs.listPersonal(project, 'chats'), isEmpty);

    // Even handed alice's bytes, bob's key doesn't open them.
    server.personal['bob/$project/chats/c1'] =
        server.personal['alice/$project/chats/c1']!;
    expect(
      bobs.getPersonal(project, 'chats/c1'),
      throwsA(isA<CryptoFailure>()),
    );
  });

  test('a file moved to another name or project does not open', () async {
    final alice = await unlocked('alice', FakeKeyVault());
    final store = EncryptedPersonalStore(
      FakeCloud(server, 'alice'),
      () => alice,
    );
    await store.putPersonal(project, 'chats/c1', chat);
    server.personal['alice/$project/chats/c2'] =
        server.personal['alice/$project/chats/c1']!;
    expect(
      store.getPersonal(project, 'chats/c2'),
      throwsA(isA<CryptoFailure>()),
    );
  });

  test('nothing goes up or comes down while the key is locked', () async {
    final store = EncryptedPersonalStore(
      FakeCloud(server, 'alice'),
      () => null,
    );
    expect(
      store.putPersonal(project, 'chats/c1', chat),
      throwsA(isA<CryptoFailure>()),
    );
    expect(server.personal, isEmpty);
  });

  test('a full account refuses, and removing works', () async {
    final alice = await unlocked('alice', FakeKeyVault());
    final store = EncryptedPersonalStore(
      FakeCloud(server, 'alice'),
      () => alice,
    );
    await store.putPersonal(project, 'chats/c1', chat);
    server.picturesFull = true;
    expect(
      store.putPersonal(project, 'chats/c2', chat),
      throwsA(isA<CloudFull>()),
    );
    await store.removePersonal(project, 'chats/c1');
    await store.removePersonal(project, 'chats/c1');
    expect(await store.listPersonal(project, 'chats'), isEmpty);
  });
}
