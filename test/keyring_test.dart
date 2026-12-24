import 'package:encrypted_sync/cloud/cloud_types.dart';
import 'package:encrypted_sync/crypto/approval_code.dart';
import 'package:encrypted_sync/crypto/content_cipher.dart';
import 'package:encrypted_sync/crypto/crypto_failure.dart';
import 'package:encrypted_sync/crypto/keyring.dart';
import 'package:encrypted_sync/crypto/sealing.dart';
import 'package:encrypted_sync/testing/fake_keys.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  late FakeKeyServer server;

  setUp(() => server = FakeKeyServer());

  Keyring device(String account, String device, [FakeKeyVault? vault]) =>
      Keyring(
        keys: FakeKeyStore(server, account),
        vault: vault ?? FakeKeyVault(),
        accountId: account,
        deviceId: device,
      );

  /// [account]'s first device, set up.
  Future<Keyring> firstDevice(String account) async {
    final keyring = device(account, '$account-1');
    await keyring.load();
    await keyring.setUp();
    return keyring;
  }

  group('account key', () {
    test('the first device makes it and keeps it in the keychain', () async {
      final vault = FakeKeyVault();
      final first = device('alice', 'laptop', vault);
      expect(await first.load(), AccountKeyState.needsSetUp);
      final code = await first.setUp();
      expect(code, matches(RegExp(r'^\w{4}(-\w{4}){2}$')));
      expect(first.isUnlocked, isTrue);
      expect(server.publicKeys['alice'], first.publicKey);

      final again = device('alice', 'laptop', vault);
      expect(await again.load(), AccountKeyState.unlocked);
      expect(again.fingerprint, first.fingerprint);
    });

    test('each app keeps its own key in a keychain they share, and '
        'slugger\'s slots keep their names', () async {
      final vault = FakeKeyVault();
      final slugger = device('alice', 'laptop', vault);
      await slugger.load();
      await slugger.setUp();
      expect(vault.values.keys, everyElement(startsWith('slugger.')));
      expect(vault.values, contains('slugger.account_key.alice'));

      final other = Keyring(
        keys: FakeKeyStore(FakeKeyServer(), 'alice'),
        vault: vault,
        accountId: 'alice',
        deviceId: 'laptop',
        app: 'chapterai',
      );
      expect(await other.load(), AccountKeyState.needsSetUp);
      await other.setUp();
      expect(other.fingerprint, isNot(slugger.fingerprint));
      expect(vault.values, contains('chapterai.account_key.alice'));

      await other.forget();
      expect(vault.values.keys, everyElement(startsWith('slugger.')));
      final again = device('alice', 'laptop', vault);
      expect(await again.load(), AccountKeyState.unlocked);
      expect(again.fingerprint, slugger.fingerprint);
    });

    test('a key kept before a lost reply is the one set up again', () async {
      final vault = FakeKeyVault();
      final first = device('alice', 'laptop', vault);
      await first.load();
      await first.setUp();
      final kept = first.publicKey;
      server.publicKeys.clear();
      server.recovery.clear();

      final retry = device('alice', 'laptop', vault);
      expect(await retry.load(), AccountKeyState.needsSetUp);
      await retry.setUp();
      expect(retry.publicKey, kept);
    });

    test('a second device cannot make another account key', () async {
      await firstDevice('alice');
      final phone = device('alice', 'phone');
      expect(await phone.load(), AccountKeyState.needsUnlock);
      await expectLater(phone.setUp(), throwsA(isA<CloudConflict>()));
      expect(phone.isUnlocked, isFalse);
    });

    test('a key the cloud says was replaced is kept until the device is '
        'unlocked again', () async {
      final vault = FakeKeyVault();
      final first = device('alice', 'laptop', vault);
      await first.load();
      await first.setUp();
      final kept = vault.values['slugger.account_key.alice'];
      server.publicKeys['alice'] = (await AccountKeyPair.generate()).publicKey;
      final again = device('alice', 'laptop', vault);
      expect(await again.load(), AccountKeyState.needsUnlock);
      expect(again.isUnlocked, isFalse);
      expect(vault.values['slugger.account_key.alice'], kept);
    });

    test(
      'a replacing key sealed by anyone but the old key is refused',
      () async {
        final vault = FakeKeyVault();
        final laptop = device('alice', 'laptop', vault);
        await laptop.load();
        await laptop.setUp();
        final identity = (await laptop.deviceIdentity())!;
        final keys = FakeKeyStore(server, 'alice');
        await keys.registerDevice(
          'laptop',
          DevicePlatform.linux,
          publicKey: identity.publicKey,
          certificate: identity.certificate,
        );
        // The server swaps in a key of its own and seals it to the laptop's
        // own key, as a device replacing the account key would.
        final forged = await AccountKeyPair.generate();
        server.publicKeys['alice'] = forged.publicKey;
        server.devices['alice']!['laptop']!.sealedAccountKey =
            await Sealing.seal(
              forged.privateKey,
              identity.publicKey,
              from: forged,
              aad: ContentCipher.bind('replaced-account-key', [
                'alice',
                'laptop',
                forged.publicKey,
              ]),
            );
        final again = device('alice', 'laptop', vault);
        expect(await again.load(), AccountKeyState.needsUnlock);
        expect(again.publicKey, isNull);
      },
    );
  });

  group('replacing the account key', () {
    late FakeKeyVault vault;
    late _LostReplies store;
    late Keyring laptop;

    setUp(() async {
      vault = FakeKeyVault();
      store = _LostReplies(server, 'alice');
      laptop = Keyring(
        keys: store,
        vault: vault,
        accountId: 'alice',
        deviceId: 'laptop',
      );
      await laptop.load();
      await laptop.setUp();
      server.projects['p1'] = FakeKeyProject('alice');
    });

    test('a try after one whose reply was lost keeps the project keys '
        'readable', () async {
      final key = await laptop.makeProjectKey('p1', 1);
      store.loseReply = true;
      await expectLater(
        laptop.replaceAccountKey(['p1']),
        throwsA(isA<CloudUnavailable>()),
      );
      final half = server.publicKeys['alice'];
      expect(half, isNot(laptop.publicKey));

      final code = await laptop.replaceAccountKey(['p1']);
      expect(server.publicKeys['alice'], laptop.publicKey);
      expect(laptop.publicKey, isNot(half), reason: 'its code was never shown');

      final phone = device('alice', 'phone');
      await phone.load();
      await phone.recover(code);
      expect(await phone.projectKey('p1', 1), key);
    });

    test('a key another device replaced, not given to this one, is not '
        'replaced over it', () async {
      await laptop.makeProjectKey('p1', 1);
      final sealed = Map.of(server.projects['p1']!.keys);
      final other = (await AccountKeyPair.generate()).publicKey;
      server.publicKeys['alice'] = other;
      await expectLater(
        laptop.replaceAccountKey(['p1']),
        throwsA(isA<CloudConflict>()),
      );
      expect(server.publicKeys['alice'], other);
      expect(server.projects['p1']!.keys, sealed);
    });

    test('members an earlier replacement could not certify yet are '
        'certified by the next', () async {
      final bob = await firstDevice('bob');
      server.projects['p1']!.members.add('bob');
      server.projects['p2'] = FakeKeyProject('alice')..members.add('bob');
      expect(bob.publicKey, isNotNull);
      store.certifies = false;
      await laptop.replaceAccountKey(
        [],
        members: {
          'p1': {'bob': 1},
        },
      );
      store.certifies = true;
      await laptop.replaceAccountKey(
        [],
        members: {
          'p2': {'bob': 1},
        },
      );
      for (final id in ['p1', 'p2']) {
        expect(
          server.projects[id]!.certificates['bob'],
          await laptop.certifyMember(id, 'bob', 1),
          reason: id,
        );
      }
    });
  });

  group('recovery code', () {
    test('unlocks a new device; a wrong code does not', () async {
      final laptop = device('alice', 'laptop');
      await laptop.load();
      final code = await laptop.setUp();

      final phone = device('alice', 'phone');
      await phone.load();
      await expectLater(
        phone.recover('0000-0000-0000-0000-0000-0000'),
        throwsA(isA<CryptoFailure>()),
      );
      expect(phone.isUnlocked, isFalse);
      await phone.recover(code.toLowerCase());
      expect(phone.publicKey, laptop.publicKey);
    });

    test('is confirmed by typing it back, until it is replaced', () async {
      final laptop = device('alice', 'laptop');
      await laptop.load();
      final code = await laptop.setUp();
      expect(await laptop.recoveryConfirmed(), isFalse);
      expect(await laptop.keptRecoveryCode(), code, reason: 'to show again');
      expect(await laptop.confirmRecoveryCode('not a code'), isFalse);
      expect(
        await laptop.confirmRecoveryCode('0000-0000-0000-0000-0000-0000'),
        isFalse,
      );
      expect(await laptop.recoveryConfirmed(), isFalse);
      expect(await laptop.confirmRecoveryCode(code), isTrue);
      expect(await laptop.recoveryConfirmed(), isTrue);
      expect(await laptop.keptRecoveryCode(), isNull);

      final fresh = await laptop.newRecoveryCode();
      expect(await laptop.recoveryConfirmed(), isFalse);
      expect(await laptop.keptRecoveryCode(), fresh);
      expect(await laptop.confirmRecoveryCode(code), isFalse);
      expect(await laptop.confirmRecoveryCode(fresh), isTrue);
    });
  });

  group('approving a device', () {
    /// [request] as the cloud has it now.
    Future<DeviceKeyRequest> again(
      Keyring keyring,
      DeviceKeyRequest request,
    ) async => (await keyring.pendingDevices()).singleWhere(
      (r) => r.deviceId == request.deviceId,
    );

    test('both show the same six digits, then the key goes over', () async {
      final laptop = await firstDevice('alice');
      final phone = device('alice', 'phone');
      expect(await phone.load(), AccountKeyState.needsUnlock);
      await phone.requestApproval(name: 'Phone');
      expect((await phone.approvalProgress()).step, ApprovalStep.waiting);

      var request = (await laptop.pendingDevices()).single;
      expect(request.name, 'Phone');
      await expectLater(laptop.approve(request), throwsStateError);
      await laptop.review(request);
      expect(laptop.reviewCode(await again(laptop, request)), isNull);

      final shown = await phone.approvalProgress();
      expect(shown.step, ApprovalStep.comparing);
      expect(shown.code, matches(RegExp(r'^\d{3} \d{3}$')));
      request = await again(laptop, request);
      expect(laptop.reviewCode(request), shown.code);
      expect((await phone.approvalProgress()).code, shown.code);

      await laptop.approve(request);
      expect(await laptop.pendingDevices(), isEmpty);
      expect((await phone.approvalProgress()).step, ApprovalStep.unlocked);
      expect(phone.publicKey, laptop.publicKey);
      expect(server.requests['alice'], isEmpty);
    });

    test('a declined device stays locked', () async {
      final laptop = await firstDevice('alice');
      final phone = device('alice', 'phone');
      await phone.load();
      await phone.requestApproval();
      await laptop.decline((await laptop.pendingDevices()).single);
      expect((await phone.approvalProgress()).step, ApprovalStep.declined);
      expect(phone.isUnlocked, isFalse);
    });

    test('a value that does not open the commitment shows no code', () async {
      final laptop = await firstDevice('alice');
      final phone = device('alice', 'phone');
      await phone.load();
      await phone.requestApproval();
      final request = (await laptop.pendingDevices()).single;
      await laptop.review(request);
      // The server reveals a value of its own choosing.
      await FakeKeyStore(server, 'alice').revealDeviceNonce(
        'phone',
        request.publicKey,
        server.requests['alice']!['phone']!.approverNonce!,
        ApprovalCode.nonce(),
      );
      expect(laptop.reviewCode(await again(laptop, request)), isNull);
    });

    test('reviewing again starts over with a new key', () async {
      final laptop = await firstDevice('alice');
      final phone = device('alice', 'phone');
      await phone.load();
      await phone.requestApproval();
      final request = (await laptop.pendingDevices()).single;
      await laptop.review(request);
      final first = await phone.approvalProgress();
      expect(first.step, ApprovalStep.comparing);

      // The laptop restarted, and Review was chosen there again.
      final restarted = device('alice', 'alice-1');
      await restarted.review(request);
      expect((await phone.approvalProgress()).step, ApprovalStep.restart);
      await phone.requestApproval(fresh: true);
      final fresh = (await laptop.pendingDevices()).single;
      expect(fresh.publicKey, isNot(request.publicKey));
      expect(fresh.approverNonce, isNull);
    });

    test('an answer no code was compared for is not taken', () async {
      final laptop = await firstDevice('alice');
      final phone = device('alice', 'phone');
      await phone.load();
      await phone.requestApproval();
      // The server answers with the real key's public half named, but a
      // key of its own sealed, before any code was shown.
      final request = server.requests['alice']!['phone']!;
      final forged = await AccountKeyPair.generate();
      server.publicKeys['alice'] = forged.publicKey;
      await FakeKeyStore(server, 'alice').answerDeviceKey(
        'phone',
        request.publicKey,
        await Sealing.seal(
          forged.privateKey,
          request.publicKey,
          from: forged,
          aad: ContentCipher.bind('device-key', ['alice', 'phone']),
        ),
      );
      expect((await phone.approvalProgress()).step, ApprovalStep.restart);
      expect(phone.isUnlocked, isFalse);
      expect(laptop.isUnlocked, isTrue);
    });

    test('an account key the cloud shows only the new device gives two '
        'different codes', () async {
      final laptop = await firstDevice('alice');
      final phone = device('alice', 'phone');
      await phone.load();
      await phone.requestApproval();
      final request = (await laptop.pendingDevices()).single;
      await laptop.review(request);
      final real = server.publicKeys['alice']!;
      server.publicKeys['alice'] = (await AccountKeyPair.generate()).publicKey;
      final shown = await phone.approvalProgress();
      server.publicKeys['alice'] = real;
      expect(shown.step, ApprovalStep.comparing);
      final code = laptop.reviewCode(await again(laptop, request));
      expect(code, isNotNull);
      expect(code, isNot(shown.code));
    });

    test('a key slipped in by the server is refused', () async {
      final laptop = await firstDevice('alice');
      final phone = device('alice', 'phone');
      await phone.load();
      await phone.requestApproval();
      await laptop.review((await laptop.pendingDevices()).single);
      expect((await phone.approvalProgress()).step, ApprovalStep.comparing);
      // The server seals a key of its own to the phone.
      final request = server.requests['alice']!['phone']!;
      final forged = await AccountKeyPair.generate();
      await FakeKeyStore(server, 'alice').answerDeviceKey(
        'phone',
        request.publicKey,
        await Sealing.seal(
          forged.privateKey,
          request.publicKey,
          from: forged,
          aad: ContentCipher.bind('device-key', ['alice', 'phone']),
        ),
      );
      await expectLater(
        phone.approvalProgress(),
        throwsA(isA<CryptoFailure>()),
      );
      expect(phone.isUnlocked, isFalse);
    });

    test('a request that changed after it was shown is not answered', () async {
      final laptop = await firstDevice('alice');
      final phone = device('alice', 'phone');
      await phone.load();
      await phone.requestApproval();
      var shown = (await laptop.pendingDevices()).single;
      await laptop.review(shown);
      await phone.approvalProgress();
      shown = await again(laptop, shown);
      expect(laptop.reviewCode(shown), isNotNull);
      // Asked again with another key, as by a reinstall or the server.
      await phone.requestApproval(fresh: true);
      await expectLater(laptop.approve(shown), throwsA(isA<CloudConflict>()));
    });
  });

  group('project and script keys', () {
    late Keyring alice, bob;

    setUp(() async {
      alice = await firstDevice('alice');
      bob = await firstDevice('bob');
      server.projects['p1'] = FakeKeyProject('alice')..members.add('bob');
      server.scripts['s1'] = FakeKeyScript('p1');
    });

    test('the owner seals the project key to each member', () async {
      final key = await alice.makeProjectKey(
        'p1',
        1,
        members: {'bob': bob.publicKey!},
      );
      expect(await bob.projectKey('p1', 1), key);
      expect(await bob.projectKey('p1', 2), isNull);
      await expectLater(
        bob.makeProjectKey('p1', 2),
        throwsA(isA<CloudAccessDenied>()),
      );
    });

    test('a second owner device making the same version loses', () async {
      final key = await alice.makeProjectKey('p1', 1);
      final aliceAgain = device('alice', 'phone');
      await aliceAgain.load();
      await aliceAgain.recover(await _codeFor(alice));
      await expectLater(
        aliceAgain.makeProjectKey('p1', 1),
        throwsA(isA<CloudConflict>()),
      );
      expect(await aliceAgain.projectKey('p1', 1), key);
    });

    test('only a copy the owner sealed is taken', () async {
      final carol = await firstDevice('carol');
      final key = await alice.makeProjectKey(
        'p1',
        1,
        members: {'bob': bob.publicKey!},
      );
      server.projects['p1']!.members.add('carol');
      expect(await carol.projectKey('p1', 1), isNull);
      // Another member, or the server, seals one to her.
      await bob.shareProjectKey('p1', 1, {'carol': carol.publicKey!});
      await expectLater(
        carol.projectKey('p1', 1),
        throwsA(isA<CryptoFailure>()),
      );
      expect(await carol.latestProjectKey('p1'), isNull);
      await alice.shareProjectKey('p1', 1, {'carol': carol.publicKey!});
      expect(await carol.projectKey('p1', 1), key);
    });

    test('a version the server makes up is passed over', () async {
      final key = await alice.makeProjectKey(
        'p1',
        1,
        members: {'bob': bob.publicKey!},
      );
      final stranger = await AccountKeyPair.generate();
      server.projects['p1']!
        ..keyVersion = 2
        ..keys[(2, 'bob')] = await Sealing.seal(
          ContentCipher.newKey(),
          bob.publicKey!,
          from: stranger,
          aad: ContentCipher.bind('project-key', ['p1', 2]),
        );
      final latest = (await bob.latestProjectKey('p1'))!;
      expect(latest.version, 1);
      expect(latest.key, key);
    });

    test('a member is certified only by the owner, up to a version', () async {
      final certificate = await alice.certifyMember('p1', 'bob', 3);
      expect(
        await alice.certifiedVersion(
          'p1',
          CloudMember(
            userId: 'bob',
            role: CloudRole.editor,
            certificate: certificate,
          ),
        ),
        3,
      );
      for (final (project, user, forged) in [
        ('p2', 'bob', certificate),
        ('p1', 'carol', certificate),
        ('p1', 'bob', certificate.replaceFirst('MC1:3:', 'MC1:4:')),
        ('p1', 'bob', await bob.certifyMember('p1', 'bob', 3)),
        ('p1', 'bob', null),
      ]) {
        expect(
          await alice.certifiedVersion(
            project,
            CloudMember(
              userId: user,
              role: CloudRole.editor,
              certificate: forged,
            ),
          ),
          isNull,
        );
      }
    });

    test('a script key opens for every member, through any version', () async {
      await alice.makeProjectKey('p1', 1, members: {'bob': bob.publicKey!});
      final made = await bob.makeScriptKey(
        's1',
        1,
        projectId: 'p1',
        projectKeyVersion: 1,
      );
      expect(await alice.scriptKey('s1', 1, projectId: 'p1'), made.key);
      await expectLater(
        alice.makeScriptKey('s1', 1, projectId: 'p1', projectKeyVersion: 1),
        throwsA(isA<CloudConflict>()),
      );

      // Rotated: a member given only the new project key still reads the
      // script key, wrapped again under it.
      final dave = await firstDevice('dave');
      server.projects['p1']!.members.add('dave');
      await alice.makeProjectKey(
        'p1',
        2,
        members: {'bob': bob.publicKey!, 'dave': dave.publicKey!},
      );
      expect(await dave.scriptKey('s1', 1, projectId: 'p1'), isNull);
      await alice.rewrapScriptKey(
        's1',
        1,
        fromProjectId: 'p1',
        projectId: 'p1',
        projectKeyVersion: 2,
      );
      expect(await dave.scriptKey('s1', 1, projectId: 'p1'), made.key);
    });

    test('script keys open together in one request', () async {
      await alice.makeProjectKey('p1', 1, members: {'bob': bob.publicKey!});
      server.scripts['s2'] = FakeKeyScript('p1');
      server.scripts['elsewhere'] = FakeKeyScript('p2');
      server.projects['p2'] = FakeKeyProject('carol');
      final s1 = await bob.makeScriptKey(
        's1',
        1,
        projectId: 'p1',
        projectKeyVersion: 1,
      );
      final s2 = await alice.makeScriptKey(
        's2',
        1,
        projectId: 'p1',
        projectKeyVersion: 1,
      );

      // Alice's phone, just opened: nothing in memory yet.
      final store = _OneReadOnly(server, 'alice');
      final phone = Keyring(
        keys: store,
        vault: FakeKeyVault(),
        accountId: 'alice',
        deviceId: 'phone',
      );
      await phone.load();
      await phone.recover(await _codeFor(alice));
      await phone.openScriptKeys({'s1': 1, 's2': 1, 'elsewhere': 1});
      expect(store.bulkReads, 1);
      store.closed = true;
      expect(await phone.scriptKey('s1', 1), s1.key);
      expect(await phone.scriptKey('s2', 1), s2.key);
    });

    test('a moved script is wrapped again for its new project', () async {
      await alice.makeProjectKey('p1', 1);
      final made = await alice.makeScriptKey(
        's1',
        1,
        projectId: 'p1',
        projectKeyVersion: 1,
      );
      final erin = await firstDevice('erin');
      server.projects['p2'] = FakeKeyProject('alice')..members.add('erin');
      await alice.makeProjectKey('p2', 1, members: {'erin': erin.publicKey!});
      server.scripts['s1']!.projectId = 'p2';
      await alice.rewrapScriptKey(
        's1',
        1,
        fromProjectId: 'p1',
        projectId: 'p2',
        projectKeyVersion: 1,
      );
      expect(await erin.scriptKey('s1', 1, projectId: 'p2'), made.key);
    });

    test('a damaged copy of a script key leaves the others to open', () async {
      await alice.makeProjectKey('p1', 1);
      final made = await alice.makeScriptKey(
        's1',
        1,
        projectId: 'p1',
        projectKeyVersion: 1,
      );
      await alice.makeProjectKey('p1', 2);
      await alice.rewrapScriptKey(
        's1',
        1,
        fromProjectId: 'p1',
        projectId: 'p1',
        projectKeyVersion: 2,
      );
      final wraps = server.scripts['s1']!.wraps;
      final (first, second) = (wraps[0], wraps[1]);
      CloudScriptKey damaged(CloudScriptKey wrap, CloudScriptKey other) =>
          CloudScriptKey(
            version: wrap.version,
            projectId: wrap.projectId,
            projectKeyVersion: wrap.projectKeyVersion,
            wrappedKey: other.wrappedKey,
          );

      for (final kept in [
        [first, damaged(second, first)],
        [damaged(first, second), second],
      ]) {
        wraps
          ..clear()
          ..addAll(kept);
        final phone = device('alice', 'phone');
        await phone.load();
        await phone.recover(await _codeFor(alice));
        expect(await phone.scriptKey('s1', 1, projectId: 'p1'), made.key);
      }
    });

    test('a wrap moved to another script is refused', () async {
      await alice.makeProjectKey('p1', 1);
      await alice.makeScriptKey('s1', 1, projectId: 'p1', projectKeyVersion: 1);
      server.scripts['s2'] = FakeKeyScript('p1')
        ..keyVersion = 1
        ..wraps.addAll(server.scripts['s1']!.wraps);
      await expectLater(
        alice.scriptKey('s2', 1, projectId: 'p1'),
        throwsA(isA<CryptoFailure>()),
      );
    });
  });
}

/// A recovery code for [keyring]'s account, replacing the one it had.
Future<String> _codeFor(Keyring keyring) => keyring.newRecoveryCode();

/// A key store that counts reads of many scripts' keys, and refuses reads
/// of one script's once [closed].
class _OneReadOnly extends FakeKeyStore {
  _OneReadOnly(super.server, super.userId);

  int bulkReads = 0;
  bool closed = false;

  @override
  Future<Map<String, List<CloudScriptKey>>> scriptKeysOf(
    Iterable<String> scriptIds,
  ) {
    bulkReads++;
    return super.scriptKeysOf(scriptIds);
  }

  @override
  Future<List<CloudScriptKey>> scriptKeys(String scriptId) {
    if (closed) throw StateError('read $scriptId on its own');
    return super.scriptKeys(scriptId);
  }
}

/// A key store that can lose the reply to a replaced account key, and be
/// offline when members are certified.
class _LostReplies extends FakeKeyStore {
  _LostReplies(super.server, super.userId);

  bool loseReply = false;
  bool certifies = true;

  @override
  Future<void> replaceAccountKey({
    required String publicKey,
    required String wrappedKey,
    required Map<(String, int), String> projectKeys,
    required Map<String, KeptDevice> devices,
  }) async {
    await super.replaceAccountKey(
      publicKey: publicKey,
      wrappedKey: wrappedKey,
      projectKeys: projectKeys,
      devices: devices,
    );
    if (loseReply) {
      loseReply = false;
      throw const CloudUnavailable('the reply was lost');
    }
  }

  @override
  Future<void> certifyMembers(
    String projectId,
    Map<String, String> certificates,
  ) async {
    if (!certifies) throw const CloudUnavailable('offline');
    await super.certifyMembers(projectId, certificates);
  }
}
