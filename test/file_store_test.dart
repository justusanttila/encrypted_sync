import 'dart:typed_data';

import 'package:encrypted_sync/cloud/cloud_types.dart';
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
  late FakeCloud cloud;
  late _Keys keys;
  late EncryptedFileStore files;
  const script = '20000000-0000-4000-8000-000000000001';
  final picture = Uint8List.fromList([0x89, 0x50, 0x4e, 0x47, 1, 2, 3, 4]);

  setUp(() async {
    server = FakeServer();
    cloud = FakeCloud(server, 'alice');
    await cloud.claimProject('library', 'Library');
    await cloud.addScript(script, 'library', 'Book');
    keys = _Keys();
    files = EncryptedFileStore(cloud, keys);
  });

  test('a file goes up sealed and comes back as it was', () async {
    await files.putFile(script, 'p1', picture);
    final stored = server.files[script]!['p1']!;
    expect(stored.length, greaterThan(picture.length));
    expect(
      String.fromCharCodes(stored).contains(String.fromCharCodes(picture)),
      isFalse,
    );
    expect(await files.getFile(script, 'p1'), picture);
  });

  test('a file sealed with an older key version still opens', () async {
    await files.putFile(script, 'p1', picture);
    keys.rotate();
    expect(await files.getFile(script, 'p1'), picture);
  });

  test('a missing file is null', () async {
    expect(await files.getFile(script, 'none'), isNull);
  });

  test('a file put under another name does not open as this one', () async {
    await files.putFile(script, 'p1', picture);
    server.files[script]!['p2'] = server.files[script]!['p1']!;
    expect(files.getFile(script, 'p2'), throwsA(isA<CryptoFailure>()));
  });

  test('putting a name again keeps the first, and removing works', () async {
    await files.putFile(script, 'p1', picture);
    final first = server.files[script]!['p1'];
    await files.putFile(script, 'p1', picture);
    expect(server.files[script]!['p1'], same(first));
    await files.removeFile(script, 'p1');
    expect(await files.getFile(script, 'p1'), isNull);
  });

  test('a file of a script that is not there is refused', () async {
    expect(
      files.putFile('30000000-0000-4000-8000-000000000001', 'p', picture),
      throwsA(isA<CloudNotFound>()),
    );
  });

  test('a folder lists the names of its own files only', () async {
    await files.putFile(script, 'history/1', picture);
    await files.putFile(script, 'history/2', picture);
    await files.putFile(script, 'p1', picture);
    await files.putFile(script, 'history/old/3', picture);
    expect((await files.listFiles(script, 'history'))..sort(), ['1', '2']);
    expect(await files.listFiles(script, 'none'), isEmpty);
    await files.removeFile(script, 'history/1');
    expect(await files.listFiles(script, 'history'), ['2']);
    expect(await files.getFile(script, 'history/2'), picture);
  });
}
