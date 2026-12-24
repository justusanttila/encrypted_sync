import 'dart:async';
import 'dart:typed_data';

import 'package:encrypted_sync/cloud/cloud_types.dart';
import 'package:encrypted_sync/crypto/content_cipher.dart';
import 'package:encrypted_sync/crypto/keyring.dart';
import 'package:encrypted_sync/crypto/sealing.dart';
import 'package:encrypted_sync/relay/relay_access.dart';
import 'package:encrypted_sync/relay/relay_pairing.dart';
import 'package:encrypted_sync/relay/relay_session.dart';
import 'package:encrypted_sync/testing/fake_keys.dart';
import 'package:encrypted_sync/testing/fake_relay.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  late FakeKeyServer keys;
  late FakeRelayServer relays;

  setUp(() {
    keys = FakeKeyServer();
    relays = FakeRelayServer();
  });

  /// Alice's phone, with slugger set up.
  Future<Keyring> phone() async {
    final keyring = Keyring(
      keys: FakeKeyStore(keys, 'alice'),
      vault: FakeKeyVault(),
      accountId: 'alice',
      deviceId: 'phone',
    );
    await keyring.load();
    await keyring.setUp();
    return keyring;
  }

  /// Alice's relay, registered and asking to be paired with slugger.
  Future<RelayEnrollment> relay({FakeKeyVault? vault}) async {
    final cloud = FakeRelayCloud(relays, 'alice');
    await cloud.registerRelay('box', DevicePlatform.linux);
    final enrollment = RelayEnrollment(
      cloud,
      vault ?? FakeKeyVault(),
      app: 'slugger',
      accountId: 'alice',
      deviceId: 'box',
    );
    await enrollment.request(name: 'Desktop');
    return enrollment;
  }

  RelayApproval approval(Keyring keyring) =>
      RelayApproval(FakeRelayCloud(relays, 'alice'), keyring, app: 'slugger');

  Future<RelayPairing> asking() async =>
      (await FakeRelayCloud(relays, 'alice').relayPairings('slugger')).single;

  group('pairing', () {
    test(
      'both screens show one code, and the relay gets the relay key',
      () async {
        final keyring = await phone();
        final box = await relay();
        final approve = approval(keyring);

        expect((await asking()).name, 'Desktop');
        expect((await box.progress()).state, RelayEnrollmentState.waiting);

        await approve.review(await asking());
        expect(approve.code(await asking()), isNull);
        final shown = await box.progress();
        expect(shown.state, RelayEnrollmentState.comparing);
        expect(approve.code(await asking()), shown.code);

        await approve.approve(await asking());
        expect((await box.progress()).state, RelayEnrollmentState.paired);
        final key = await box.key();
        expect(key!.key, await keyring.relayKey('slugger'));
        expect(key.accountKey, keyring.publicKey);
        expect((await approve.relays()).single.current, isTrue);
      },
    );

    test('the relay key opens relay messages only', () async {
      final keyring = await phone();
      expect(
        await keyring.relayKey('slugger'),
        isNot(await keyring.relayKey('chapterai')),
      );
    });

    test(
      'a server offering its own account key gets different codes',
      () async {
        final keyring = await phone();
        final box = await relay();
        final approve = approval(keyring);
        await approve.review(await asking());

        final pairing = await asking();
        final impostor = await AccountKeyPair.generate();
        relays.pairings[('alice', 'slugger')]!['box'] = RelayPairing(
          deviceId: 'box',
          publicKey: pairing.publicKey,
          commitment: pairing.commitment,
          name: pairing.name,
          requestedAt: pairing.requestedAt,
          accountKey: impostor.publicKey,
          approverNonce: pairing.approverNonce,
        );
        final shown = await box.progress();
        expect(shown.state, RelayEnrollmentState.comparing);
        expect(approve.code(await asking()), isNull);
      },
    );

    test('an answer before any code was shown is not taken', () async {
      final keyring = await phone();
      final box = await relay();
      final pairing = await asking();
      relays.pairings[('alice', 'slugger')]!['box'] = RelayPairing(
        deviceId: 'box',
        publicKey: pairing.publicKey,
        commitment: pairing.commitment,
        name: pairing.name,
        requestedAt: pairing.requestedAt,
        accountKey: keyring.publicKey,
        approverNonce: 'x',
        deviceNonce: 'y',
        sealedKey: await keyring.sealRelayKey(
          'slugger',
          'box',
          pairing.publicKey,
        ),
      );
      expect((await box.progress()).state, RelayEnrollmentState.restart);
      expect(await box.key(), isNull);
    });

    test('approving needs a compared code', () async {
      final keyring = await phone();
      await relay();
      expect(
        () => approval(
          keyring,
        ).approve(relays.pairings[('alice', 'slugger')]!['box']!),
        throwsStateError,
      );
    });

    test('a relay unpaired by the app forgets its key', () async {
      final keyring = await phone();
      final box = await relay();
      final approve = approval(keyring);
      await approve.review(await asking());
      await box.progress();
      await approve.approve(await asking());
      await box.progress();

      await approve.remove(await asking());
      expect((await box.progress()).state, RelayEnrollmentState.declined);
      expect(await box.key(), isNull);
    });

    test(
      'a relay paired under a replaced account key is not current',
      () async {
        final keyring = await phone();
        final box = await relay();
        final approve = approval(keyring);
        await approve.review(await asking());
        await box.progress();
        await approve.approve(await asking());

        final pairing = await asking();
        relays.pairings[('alice', 'slugger')]!['box'] = RelayPairing(
          deviceId: 'box',
          publicKey: pairing.publicKey,
          commitment: pairing.commitment,
          name: pairing.name,
          requestedAt: pairing.requestedAt,
          accountKey: (await AccountKeyPair.generate()).publicKey,
          sealedKey: pairing.sealedKey,
        );
        expect((await approve.relays()).single.current, isFalse);
      },
    );
  });

  group('requests', () {
    final key = ContentCipher.newKey();

    /// The phone and the relay on slugger's channel; the relay answers
    /// with [handler].
    Future<(RelayClient, RelayServer)> joined(
      RelayHandler handler, {
      Duration quietLimit = const Duration(seconds: 30),
      Duration heartbeat = const Duration(seconds: 10),
      List<int>? phoneKey,
    }) async {
      final cloud = FakeRelayCloud(relays, 'alice');
      await cloud.registerRelay('box', DevicePlatform.linux);
      final server = RelayServer(
        await cloud.joinRelay('slugger', deviceId: 'box'),
        key,
        app: 'slugger',
        accountId: 'alice',
        deviceId: 'box',
        handler: handler,
        heartbeat: heartbeat,
      );
      await server.announce({
        'name': 'Desktop',
        'models': ['llama3'],
      });
      final client = RelayClient(
        await cloud.joinRelay('slugger', deviceId: 'phone'),
        Uint8List.fromList(phoneKey ?? key),
        app: 'slugger',
        accountId: 'alice',
        deviceId: 'phone',
        quietLimit: quietLimit,
      );
      await client.ready;
      return (client, server);
    }

    test('the phone sees the relay and what it announced', () async {
      final (client, _) = await joined((_) => const Stream.empty());
      expect(client.hosts.single.deviceId, 'box');
      expect(client.hosts.single.info, {
        'name': 'Desktop',
        'models': ['llama3'],
      });
    });

    test('a relay announced under another key is shown unreadable', () async {
      final (client, _) = await joined(
        (_) => const Stream.empty(),
        phoneKey: ContentCipher.newKey(),
      );
      expect(client.hosts.single.isReadable, isFalse);
    });

    test('replies arrive in order and end with the last', () async {
      final asked = <Map<String, Object?>>[];
      final (client, _) = await joined((request) async* {
        asked.add(request);
        for (var i = 0; i < 5; i++) {
          yield {'chunk': i};
        }
      });

      final replies = await client.exchange('box', {'prompt': 'Hi'}).toList();
      expect(asked, [
        {'prompt': 'Hi'},
      ]);
      expect([for (final r in replies) r['chunk']], [0, 1, 2, 3, 4]);
    });

    test('the channel carries ciphertext only', () async {
      final (client, _) = await joined((_) async* {
        yield {'text': 'the butler did it'};
      });
      await client.exchange('box', {'prompt': 'who did it?'}).toList();
      for (final wire in relays.sent) {
        expect(wire.body, isNot(contains('butler')));
        expect(wire.body, isNot(contains('who did it')));
      }
    });

    test('a large request and reply travel in parts', () async {
      final long = 'x' * (relayPartLength * 2 + 10);
      final (client, _) = await joined((request) async* {
        yield {'echo': request['prompt']};
      });
      final replies = await client.exchange('box', {'prompt': long}).toList();
      expect(replies.single['echo'], long);
      expect(
        relays.sent.where((w) => w.kind == RelayWireKind.request).length,
        greaterThan(2),
      );
    });

    test('a request heard twice runs once', () async {
      var runs = 0;
      final (client, _) = await joined((_) async* {
        runs++;
        yield {'ok': true};
      });
      final channel = relays.channels[('alice', 'slugger')]!.firstWhere(
        (c) => c.deviceId == 'phone',
      );
      final replies = client.exchange('box', {'prompt': 'Hi'}).toList();
      await pumpEventQueue();
      final request = relays.sent.firstWhere(
        (w) => w.kind == RelayWireKind.request,
      );
      await channel.send(request);
      await replies;
      await pumpEventQueue();
      expect(runs, 1);
    });

    test('a failure on the relay ends the replies with it', () async {
      final (client, _) = await joined((_) async* {
        yield {'chunk': 0};
        throw StateError('Ollama is not running');
      });
      final replies = <Map<String, Object?>>[];
      await expectLater(
        client.exchange('box', {}).forEach(replies.add),
        throwsA(
          isA<RelayFailed>().having(
            (e) => e.message,
            'message',
            contains('Ollama is not running'),
          ),
        ),
      );
      expect(replies, [
        {'chunk': 0},
      ]);
    });

    test('cancelling withdraws the request on the relay', () async {
      var cancelled = false;
      final replies = StreamController<Map<String, Object?>>(
        onCancel: () => cancelled = true,
      );
      addTearDown(replies.close);
      final (client, _) = await joined((_) {
        replies.add({'chunk': 0});
        return replies.stream;
      });

      final first = Completer<void>();
      final subscription = client.exchange('box', {}).listen((_) {
        if (!first.isCompleted) first.complete();
      });
      await first.future;
      await subscription.cancel();
      await pumpEventQueue();
      expect(cancelled, isTrue);
      expect(relays.sent.last.kind, RelayWireKind.cancel);
    });

    test('a long request cancelled on its way stops there', () async {
      var runs = 0;
      final (client, _) = await joined((_) async* {
        runs++;
      });
      late final StreamSubscription<void> subscription;
      Future<void>? cancelled;
      relays.drop = (wire) {
        // As soon as its first part is out.
        cancelled ??= subscription.cancel();
        return false;
      };
      subscription = client
          .exchange('box', {'prompt': 'x' * (relayPartLength * 5)})
          .listen((_) {});
      while (cancelled == null) {
        await Future<void>.delayed(Duration.zero);
      }
      await pumpEventQueue();
      expect(relays.sent.last.kind, RelayWireKind.cancel);
      expect(
        relays.sent.where((w) => w.kind == RelayWireKind.request).length,
        1,
      );
      expect(runs, 0);
    });

    test('a request withdrawn while it is being opened never runs', () async {
      var runs = 0;
      final (client, _) = await joined((_) async* {
        runs++;
      });
      final phone = relays.channels[('alice', 'slugger')]!.firstWhere(
        (c) => c.deviceId == 'phone',
      );
      relays.drop = (wire) => wire.kind == RelayWireKind.request;
      final subscription = client
          .exchange('box', {'prompt': 'Hi'})
          .listen((_) {});
      await pumpEventQueue();
      await subscription.cancel();
      relays.drop = null;
      final request = relays.sent.firstWhere(
        (w) => w.kind == RelayWireKind.request,
      );
      final cancel = relays.sent.last;
      await Future.wait([phone.send(request), phone.send(cancel)]);
      await pumpEventQueue();
      expect(runs, 0);
    });

    test('a dropped channel is left to whoever joined it', () async {
      await joined((_) => const Stream.empty());
      relays.failChannels('alice');
      // Nothing escapes the relay's server as an uncaught error.
      await pumpEventQueue();
    });

    test('a relay that is offline is said so at once', () async {
      final (client, _) = await joined((_) => const Stream.empty());
      await expectLater(
        client.exchange('elsewhere', {}).toList(),
        throwsA(isA<RelayUnavailable>()),
      );
    });

    test('a relay that leaves mid-reply ends it', () async {
      final hold = Completer<void>();
      final (client, server) = await joined((_) async* {
        yield {'chunk': 0};
        await hold.future;
      });
      final replies = client.exchange('box', {}).toList();
      await pumpEventQueue();
      final relayChannel = relays.channels[('alice', 'slugger')]!.firstWhere(
        (c) => c.deviceId == 'box',
      );
      await server.close();
      await relayChannel.leave();
      await expectLater(replies, throwsA(isA<RelayUnavailable>()));
    });

    test('a lost reply ends the request once the relay goes quiet', () async {
      final (client, _) = await joined((_) async* {
        yield {'chunk': 0};
      }, quietLimit: const Duration(milliseconds: 200));
      relays.drop = (wire) => wire.kind == RelayWireKind.reply;
      await expectLater(
        client.exchange('box', {}).toList(),
        throwsA(isA<RelayUnavailable>()),
      );
    });

    test('a slow request stays alive while the relay says it works', () async {
      final (client, _) = await joined(
        (_) async* {
          await Future<void>.delayed(const Duration(milliseconds: 500));
          yield {'text': 'done'};
        },
        quietLimit: const Duration(milliseconds: 200),
        heartbeat: const Duration(milliseconds: 50),
      );
      expect(await client.exchange('box', {}).toList(), [
        {'text': 'done'},
      ]);
    });
  });

  group('access', () {
    /// A relay [deviceId] on slugger's channel, announcing [name] sealed
    /// with [key].
    Future<RelayServer> serving(
      String deviceId,
      String name,
      List<int> key,
    ) async {
      final cloud = FakeRelayCloud(relays, 'alice');
      await cloud.registerRelay(deviceId, DevicePlatform.linux);
      final server = RelayServer(
        await cloud.joinRelay('slugger', deviceId: deviceId),
        Uint8List.fromList(key),
        app: 'slugger',
        accountId: 'alice',
        deviceId: deviceId,
        handler: (request) => Stream.value({'from': name}),
      );
      await server.announce({'name': name});
      return server;
    }

    RelayAccess access(Keyring keyring) =>
        RelayAccess(FakeRelayCloud(relays, 'alice'), keyring, app: 'slugger');

    test('the preferred relay is picked while it is there', () async {
      final keyring = await phone();
      final key = await keyring.relayKey('slugger');
      await serving('stale', 'Old laptop', ContentCipher.newKey());
      await serving('box', 'Desktop', key);
      final laptop = await serving('laptop', 'Laptop', key);
      final relayAccess = access(keyring);

      expect((await relayAccess.pick())!.info!['name'], 'Desktop');
      expect(
        (await relayAccess.pick(preferred: 'laptop'))!.info!['name'],
        'Laptop',
      );
      expect(
        (await relayAccess.pick(preferred: 'stale'))!.deviceId,
        'box',
        reason: 'a relay the app can not read is never picked',
      );
      final replies = (await relayAccess.client()).exchange('laptop', {});
      expect(await replies.toList(), [
        {'from': 'Laptop'},
      ]);

      await laptop.close();
      await relays.channels[('alice', 'slugger')]!
          .firstWhere((c) => c.deviceId == 'laptop')
          .leave();
      expect((await relayAccess.pick(preferred: 'laptop'))!.deviceId, 'box');
      expect(
        relays.channels[('alice', 'slugger')]!.where(
          (c) => c.deviceId == 'phone',
        ),
        hasLength(1),
        reason: 'the channel is joined once',
      );
      await relayAccess.close();
      expect(
        relays.channels[('alice', 'slugger')]!.where(
          (c) => c.deviceId == 'phone',
        ),
        isEmpty,
      );
    });

    test('no relay is picked when none is there', () async {
      final relayAccess = access(await phone());
      expect(await relayAccess.pick(), isNull);
    });

    test('a failed channel is joined again', () async {
      final keyring = await phone();
      await serving('box', 'Desktop', await keyring.relayKey('slugger'));
      final relayAccess = access(keyring);
      final first = await relayAccess.client();
      await relays.channels[('alice', 'slugger')]!
          .firstWhere((c) => c.deviceId == 'phone')
          .leave();

      final second = await relayAccess.client();
      expect(second, isNot(same(first)));
      expect(await second.exchange('box', {}).toList(), [
        {'from': 'Desktop'},
      ]);
    });

    test('a locked account key is said so', () async {
      final keyring = Keyring(
        keys: FakeKeyStore(keys, 'alice'),
        vault: FakeKeyVault(),
        accountId: 'alice',
        deviceId: 'tablet',
      );
      await expectLater(access(keyring).client(), throwsStateError);
    });
  });
}
