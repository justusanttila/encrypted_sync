// What an account has seen of a script (EncryptedSeenStore): sealed with
// the script's key, and written by its devices in turn.
import 'dart:convert';
import 'dart:typed_data';

import 'package:encrypted_sync/crypto/crypto_failure.dart';
import 'package:encrypted_sync/crypto/encrypted_cloud.dart';
import 'package:encrypted_sync/crypto/keyring_types.dart';
import 'package:encrypted_sync/testing/fake_cloud.dart';
import 'package:flutter_test/flutter_test.dart';

/// One key per script, version 1, and a second version once [rotate]d.
class _Keys implements ContentKeys {
  int version = 1;

  Uint8List _key(String scriptId, int version) =>
      Uint8List.fromList(List.generate(32, (i) => (i + version) % 256));

  void rotate() => version++;

  @override
  bool get isUnlocked => true;

  @override
  Future<VersionedKey> scriptWriteKey(String scriptId) async =>
      VersionedKey(version, _key(scriptId, version));

  @override
  Future<Uint8List> scriptReadKey(String scriptId, int version) async =>
      _key(scriptId, version);

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  late FakeServer server;
  late _Keys keys;
  late EncryptedSeenStore laptop;
  late EncryptedSeenStore phone;
  const script = '20000000-0000-4000-8000-000000000001';
  const other = '20000000-0000-4000-8000-000000000002';
  final record = Uint8List.fromList(utf8.encode('{"upTo":{"a":3}}'));

  setUp(() async {
    server = FakeServer();
    final cloud = FakeCloud(server, 'alice');
    await cloud.claimProject('library', 'Library');
    await cloud.addScript(script, 'library', 'Pilot');
    await cloud.addScript(other, 'library', 'Episode 2');
    keys = _Keys();
    laptop = EncryptedSeenStore(cloud, keys);
    phone = EncryptedSeenStore(FakeCloud(server, 'alice'), keys);
  });

  test('a record goes up sealed and comes back as it was', () async {
    expect(await laptop.seenRecord(script), isNull);
    expect(await laptop.putSeen(script, record, over: 0), 1);
    final stored = server.seen[script]!['alice']!.record;
    expect(String.fromCharCodes(stored).contains('upTo'), isFalse);
    final read = (await phone.seenRecord(script))!;
    expect(read.record, record);
    expect(read.version, 1);
  });

  test('a device writes only over the version it read', () async {
    await laptop.putSeen(script, record, over: 0);
    expect(await phone.putSeen(script, record, over: 0), isNull);
    expect(await phone.putSeen(script, record, over: 1), 2);
    expect(await laptop.putSeen(script, record, over: 1), isNull);
  });

  test('a record sealed with an older key version still opens', () async {
    await laptop.putSeen(script, record, over: 0);
    keys.rotate();
    expect((await phone.seenRecord(script))!.record, record);
  });

  test("one script's record does not open as another's", () async {
    await laptop.putSeen(script, record, over: 0);
    server.seen[other] = {'alice': server.seen[script]!['alice']!};
    expect(phone.seenRecord(other), throwsA(isA<CryptoFailure>()));
  });
}
