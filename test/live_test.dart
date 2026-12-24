import 'dart:typed_data';

import 'package:encrypted_sync/cloud/cloud_services.dart';
import 'package:encrypted_sync/cloud/cloud_types.dart';
import 'package:encrypted_sync/crypto/content_cipher.dart';
import 'package:encrypted_sync/crypto/encrypted_cloud.dart';
import 'package:encrypted_sync/crypto/keyring.dart';
import 'package:encrypted_sync/testing/fake_cloud.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  late FakeServer server;
  late _Keys mine, theirs;
  late LiveChannel sender, listener;
  late List<Object> heard;

  setUp(() async {
    server = FakeServer();
    final cloud = FakeCloud(server, 'alice');
    await cloud.claimProject('p1', 'Pilot');
    await cloud.addScript('s1', 'p1', 'Pilot');
    final key = ContentCipher.newKey();
    mine = _Keys(key);
    theirs = _Keys(key);
    sender = await EncryptedLiveTransport(
      cloud,
      mine,
    ).join('s1', deviceId: 'laptop');
    listener = await EncryptedLiveTransport(
      cloud,
      theirs,
    ).join('s1', deviceId: 'phone');
    heard = [];
    listener.messages.listen(heard.add, onError: heard.add);
    await pumpEventQueue();
    heard.clear();
  });

  test('a place whose key can\'t be fetched now is passed over, and the '
      'channel goes on', () async {
    theirs.offline = true;
    await sender.send(const LivePlace('laptop', 'scene 3'));
    await sender.send(const LivePushed('laptop', 7, place: 'scene 3'));
    await pumpEventQueue();
    expect(heard.single, isA<LivePushed>());
    expect((heard.single as LivePushed).position, 7);
    expect((heard.single as LivePushed).place, isNull);

    theirs.offline = false;
    await sender.send(const LivePlace('laptop', 'scene 4'));
    await pumpEventQueue();
    expect((heard.last as LivePlace).place, 'scene 4');
  });

  test('a notice goes out without its place while there is no key to seal '
      'it with', () async {
    mine.offline = true;
    await sender.send(const LivePushed('laptop', 8, place: 'scene 3'));
    await pumpEventQueue();
    expect((heard.single as LivePushed).position, 8);
    expect((heard.single as LivePushed).place, isNull);
  });
}

/// One script key, out of reach while [offline].
class _Keys implements ContentKeys {
  _Keys(this.key);

  final Uint8List key;
  bool offline = false;

  @override
  Future<VersionedKey> scriptWriteKey(String scriptId) async =>
      offline ? throw const CloudUnavailable('offline') : VersionedKey(1, key);

  @override
  Future<Uint8List> scriptReadKey(String scriptId, int version) async =>
      offline ? throw const CloudUnavailable('offline') : key;

  @override
  Object? noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
