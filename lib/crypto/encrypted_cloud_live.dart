part of 'encrypted_cloud.dart';

/// Live channels whose places are encrypted like activity, and whose
/// batches are sealed like the log's. A notice's log position is left as
/// it is: the cloud knows it anyway.
class EncryptedLiveTransport implements LiveCollaborationTransport {
  EncryptedLiveTransport(this.inner, this.keys);

  final LiveCollaborationTransport inner;
  final ContentKeys keys;

  @override
  Future<LiveChannel> join(String scriptId, {required String deviceId}) async =>
      _EncryptedChannel(
        await inner.join(scriptId, deviceId: deviceId),
        scriptId,
        keys,
      );

  /// A project's channel carries no content, only who came, went or moved.
  @override
  Future<LiveChannel> joinProject(
    String projectId, {
    required String deviceId,
  }) => inner.joinProject(projectId, deviceId: deviceId);
}

class _EncryptedChannel implements LiveChannel {
  _EncryptedChannel(this.inner, this.scriptId, this.keys);

  final LiveChannel inner;
  final String scriptId;
  final ContentKeys keys;

  /// Places that cannot be read here are dropped, and so are batches: the
  /// notice is kept, and the batch is pulled instead. The same goes while
  /// the key can't be fetched, as an error on the channel means it dropped.
  @override
  Stream<LiveMessage> get messages => inner.messages
      .asyncMap<LiveMessage?>(
        (message) async => switch (message) {
          LivePushed(:final deviceId, :final position, :final batch) =>
            LivePushed(
              deviceId,
              position,
              batch: batch == null
                  ? null
                  : await _LiveBatches.open(keys, scriptId, batch),
              place: await _open(deviceId, message.place),
            ),
          LivePlace(:final deviceId, :final place) =>
            place == null
                ? message
                : switch (await _open(deviceId, place)) {
                    null => null,
                    final opened => LivePlace(deviceId, opened),
                  },
          LiveHere() ||
          LiveLeft() ||
          LiveMoved() ||
          LiveChanged() ||
          LiveGone() => message,
        },
      )
      .where((m) => m != null)
      .cast<LiveMessage>();

  Future<String?> _open(String deviceId, String? place) async {
    try {
      return await _Places.open(keys, scriptId, deviceId, place);
    } on CloudUnavailable {
      return null;
    }
  }

  /// The place sealed for a notice, or null when it can't be: what the
  /// notice is about matters more.
  Future<String?> _seal(String deviceId, String? place) async {
    try {
      return await _Places.seal(keys, scriptId, deviceId, place);
    } on CloudException {
      return null;
    } on CryptoFailure {
      return null;
    }
  }

  @override
  Future<void> send(LiveMessage message) async => inner.send(switch (message) {
    LivePushed(:final deviceId, :final position, :final batch) => LivePushed(
      deviceId,
      position,
      batch: batch == null
          ? null
          : await _LiveBatches.seal(keys, scriptId, batch),
      place: await _seal(deviceId, message.place),
    ),
    LivePlace(:final deviceId, :final place) => LivePlace(
      deviceId,
      await _Places.seal(keys, scriptId, deviceId, place),
    ),
    LiveHere() ||
    LiveLeft() ||
    LiveMoved() ||
    LiveChanged() ||
    LiveGone() => message,
  });

  @override
  Future<void> leave() => inner.leave();
}
