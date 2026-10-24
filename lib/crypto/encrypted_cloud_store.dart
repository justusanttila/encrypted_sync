part of 'encrypted_cloud.dart';

/// Where a writer is, encrypted with the script's key and bound to the
/// device it is about, for activity and live channels alike.
abstract final class _Places {
  static Uint8List _aad(String scriptId, String deviceId, int version) =>
      ContentCipher.bind('place', [scriptId, deviceId, version]);

  static Future<String?> seal(
    ContentKeys keys,
    String scriptId,
    String deviceId,
    String? place,
  ) async {
    if (place == null) return null;
    final key = await keys.scriptWriteKey(scriptId);
    return SealedText.seal(place, key, (v) => _aad(scriptId, deviceId, v));
  }

  /// The place, or null when it cannot be read here.
  static Future<String?> open(
    ContentKeys keys,
    String scriptId,
    String deviceId,
    String? sealed,
  ) async {
    if (sealed == null) return null;
    final version = SealedText.versionOf(sealed);
    if (version == null) return null;
    return _orNull(
      () async => SealedText.open(
        sealed,
        await keys.scriptReadKey(scriptId, version),
        (v) => _aad(scriptId, deviceId, v),
      ),
    );
  }
}

/// Batches passed on over a live channel, sealed with the script's key and
/// bound to where they sit in the log, so one cannot be passed off as
/// another or moved.
abstract final class _LiveBatches {
  static Uint8List _aad(String scriptId, CommittedBatch batch, int version) =>
      ContentCipher.bind('live-batch', [
        scriptId,
        batch.position,
        batch.batchId,
        batch.peerId,
        batch.framingVersion,
        batch.changeVersion,
        version,
      ]);

  static CommittedBatch _with(CommittedBatch batch, Uint8List payload) =>
      CommittedBatch(
        position: batch.position,
        batchId: batch.batchId,
        peerId: batch.peerId,
        framingVersion: batch.framingVersion,
        changeVersion: batch.changeVersion,
        payload: payload,
      );

  /// The batch sealed, or null when it cannot be (no key here): the
  /// others then pull it.
  static Future<CommittedBatch?> seal(
    ContentKeys keys,
    String scriptId,
    CommittedBatch batch,
  ) async {
    try {
      final key = await keys.scriptWriteKey(scriptId);
      return _with(
        batch,
        await EncryptedDocumentStore._seal(
          batch.payload,
          key,
          _aad(scriptId, batch, key.version),
        ),
      );
    } on CloudException {
      return null;
    } on CryptoFailure {
      return null;
    }
  }

  /// The batch opened, or null when it cannot be read here.
  static Future<CommittedBatch?> open(
    ContentKeys keys,
    String scriptId,
    CommittedBatch batch,
  ) async {
    try {
      final sealed = batch.payload;
      final version = EncryptedDocumentStore._keyVersionOf(sealed);
      return _with(
        batch,
        await ContentCipher.decrypt(
          Uint8List.sublistView(sealed, 4),
          await keys.scriptReadKey(scriptId, version),
          aad: _aad(scriptId, batch, version),
        ),
      );
    } on CloudException {
      return null;
    } on CryptoFailure {
      return null;
    }
  }
}

/// A script's log and baselines encrypted with the script's key.
///
/// A batch is committed with [sealedFraming] added to its framing version,
/// and its payload is the key version (4 bytes) and the encrypted batch,
/// bound to the script, batch, peer and versions, so the cloud cannot move
/// a batch, or change what it says it is, without the device noticing. A
/// baseline is sealed the same way, with [sealedFraming] added to its
/// snapshot version.
///
/// A plain batch in the log was written before the script was encrypted,
/// or by something that is not this app: it reads as compacted, so the
/// device starts again from the current baseline, which covers it. A plain
/// baseline is not read at all ([CloudLocked]) until the script is
/// encrypted again from a device that has it.
class EncryptedDocumentStore implements CloudDocumentStore {
  EncryptedDocumentStore(this.inner, this.keys);

  final CloudDocumentStore inner;
  final ContentKeys keys;

  /// Added to the framing and snapshot versions of what is sealed.
  static const int sealedFraming = 0x1000;

  static bool isSealed(int version) => version & sealedFraming != 0;

  static Uint8List _batchAad(
    String scriptId,
    String batchId,
    String peerId,
    int framing,
    int changeVersion,
    int keyVersion,
  ) => ContentCipher.bind('batch', [
    scriptId,
    batchId,
    peerId,
    framing,
    changeVersion,
    keyVersion,
  ]);

  static Uint8List _baselineAad(
    String scriptId,
    String snapshotId,
    int coversPosition,
    int snapshotVersion,
    int keyVersion,
  ) => ContentCipher.bind('baseline', [
    scriptId,
    snapshotId,
    coversPosition,
    snapshotVersion,
    keyVersion,
  ]);

  static Future<Uint8List> _seal(
    Uint8List plain,
    VersionedKey key,
    Uint8List aad,
  ) async {
    final sealed = await ContentCipher.encrypt(plain, key.key, aad: aad);
    return Uint8List(4 + sealed.length)
      ..buffer.asByteData().setUint32(0, key.version)
      ..setRange(4, 4 + sealed.length, sealed);
  }

  static int _keyVersionOf(Uint8List sealed) {
    if (sealed.length < 4 + ContentCipher.overhead) {
      throw const CryptoFailure('Damaged sealed payload');
    }
    return sealed.buffer.asByteData(sealed.offsetInBytes).getUint32(0);
  }

  Future<Uint8List> _open(
    String scriptId,
    Uint8List sealed,
    Uint8List Function(int keyVersion) aad,
  ) async {
    final version = _keyVersionOf(sealed);
    final key = await keys.scriptReadKey(scriptId, version);
    return ContentCipher.decrypt(
      Uint8List.sublistView(sealed, 4),
      key,
      aad: aad(version),
    );
  }

  @override
  Future<int> commitBatch(
    String scriptId, {
    required String batchId,
    required String peerId,
    required int framingVersion,
    required int changeVersion,
    required int changeCount,
    required Uint8List payload,
  }) async {
    final key = await keys.scriptWriteKey(scriptId);
    final framing = framingVersion | sealedFraming;
    return inner.commitBatch(
      scriptId,
      batchId: batchId,
      peerId: peerId,
      framingVersion: framing,
      changeVersion: changeVersion,
      changeCount: changeCount,
      payload: await _seal(
        payload,
        key,
        _batchAad(
          scriptId,
          batchId,
          peerId,
          framing,
          changeVersion,
          key.version,
        ),
      ),
    );
  }

  @override
  Future<List<CommittedBatch>> batchesAfter(
    String scriptId,
    int after, {
    int limit = 200,
  }) async {
    final opened = <CommittedBatch>[];
    for (final batch in await inner.batchesAfter(
      scriptId,
      after,
      limit: limit,
    )) {
      if (!isSealed(batch.framingVersion)) {
        throw CloudCompacted(
          'Batch ${batch.position} was written before encryption',
        );
      }
      final payload = await _open(
        scriptId,
        batch.payload,
        (keyVersion) => _batchAad(
          scriptId,
          batch.batchId,
          batch.peerId,
          batch.framingVersion,
          batch.changeVersion,
          keyVersion,
        ),
      );
      opened.add(
        CommittedBatch(
          position: batch.position,
          batchId: batch.batchId,
          peerId: batch.peerId,
          framingVersion: batch.framingVersion & ~sealedFraming,
          changeVersion: batch.changeVersion,
          payload: payload,
          byViewer: batch.byViewer,
        ),
      );
    }
    return opened;
  }

  @override
  Future<CloudBaseline?> currentBaseline(String scriptId) async {
    final baseline = await inner.currentBaseline(scriptId);
    if (baseline == null) return null;
    if (!isSealed(baseline.snapshotVersion)) {
      throw CloudLocked('Script $scriptId is not encrypted yet');
    }
    return _withVersion(baseline, baseline.snapshotVersion & ~sealedFraming);
  }

  static CloudBaseline _withVersion(CloudBaseline b, int version) =>
      CloudBaseline(
        snapshotId: b.snapshotId,
        coversPosition: b.coversPosition,
        snapshotVersion: version,
        byteSize: b.byteSize,
        sha256: b.sha256,
        versionVector: b.versionVector,
        resetPosition: b.resetPosition,
      );

  @override
  Future<void> putBaseline(
    String scriptId, {
    required String snapshotId,
    required Uint8List snapshot,
    required Uint8List versionVector,
    required int snapshotVersion,
    required int coversPosition,
    String? expected,
    bool reset = false,
  }) async {
    final key = await keys.scriptWriteKey(scriptId);
    final version = snapshotVersion | sealedFraming;
    await inner.putBaseline(
      scriptId,
      snapshotId: snapshotId,
      snapshot: await _seal(
        snapshot,
        key,
        _baselineAad(
          scriptId,
          snapshotId,
          coversPosition,
          version,
          key.version,
        ),
      ),
      versionVector: versionVector,
      snapshotVersion: version,
      coversPosition: coversPosition,
      expected: expected,
      reset: reset,
    );
  }

  @override
  Future<Uint8List> downloadBaseline(
    String scriptId,
    CloudBaseline baseline,
  ) async {
    final stored = _withVersion(
      baseline,
      baseline.snapshotVersion | sealedFraming,
    );
    final sealed = await inner.downloadBaseline(scriptId, stored);
    return _open(
      scriptId,
      sealed,
      (keyVersion) => _baselineAad(
        scriptId,
        stored.snapshotId,
        stored.coversPosition,
        stored.snapshotVersion,
        keyVersion,
      ),
    );
  }

  @override
  Future<void> reportActivity(
    String scriptId, {
    required String deviceId,
    String? place,
    bool edited = false,
    bool quick = false,
  }) async => inner.reportActivity(
    scriptId,
    deviceId: deviceId,
    place: await _Places.seal(keys, scriptId, deviceId, place),
    edited: edited,
    quick: quick,
  );

  @override
  Future<void> leaveActivity(
    String scriptId, {
    required String deviceId,
    bool closed = true,
  }) => inner.leaveActivity(scriptId, deviceId: deviceId, closed: closed);

  @override
  Future<List<CloudActivity>> recentActivity({
    Duration within = const Duration(minutes: 30),
  }) async => [
    for (final a in await inner.recentActivity(within: within))
      CloudActivity(
        scriptId: a.scriptId,
        deviceId: a.deviceId,
        userId: a.userId,
        openAt: a.openAt,
        place: await _Places.open(keys, a.scriptId, a.deviceId, a.place),
        writerId: a.writerId,
        byOwner: a.byOwner,
        editedAt: a.editedAt,
        quick: a.quick,
        away: a.away,
        asOf: a.asOf,
      ),
  ];

  @override
  Future<void> registerPeer(
    String scriptId, {
    required String peerId,
    required String deviceId,
    String? personPeerId,
  }) => inner.registerPeer(
    scriptId,
    peerId: peerId,
    deviceId: deviceId,
    personPeerId: personPeerId,
  );

  @override
  Future<List<CloudPeer>> peers(String scriptId) => inner.peers(scriptId);

  @override
  Future<void> setCheckpoint(
    String scriptId, {
    required String deviceId,
    required int position,
    String? sceneId,
  }) => inner.setCheckpoint(
    scriptId,
    deviceId: deviceId,
    position: position,
    sceneId: sceneId,
  );

  @override
  Future<List<CloudCheckpoint>> checkpoints(String scriptId) =>
      inner.checkpoints(scriptId);

  @override
  Future<List<String>> retireHistory(
    String scriptId,
    String verified, {
    bool idle = false,
  }) => inner.retireHistory(scriptId, verified, idle: idle);

  @override
  Future<void> removeBaseline(String scriptId, String snapshotId) =>
      inner.removeBaseline(scriptId, snapshotId);

  @override
  Future<void> discardUpload(String scriptId, String snapshotId) =>
      inner.discardUpload(scriptId, snapshotId);
}
