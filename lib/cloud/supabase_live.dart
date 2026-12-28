part of 'supabase_cloud.dart';

/// A script's private broadcast channel. Realtime checks the
/// `realtime.messages` policies when it is joined, so a device that may
/// not read the script is refused here. Each device tracks its presence on
/// it under its id, so the others hear at once when one comes or drops
/// off.
class _SupabaseLiveChannel implements LiveChannel {
  _SupabaseLiveChannel(this._channel, this._deviceId) {
    _channel
      // Also told, once joined, of each device already on the channel.
      ..onPresenceJoin((payload) {
        final device = payload.key;
        if (device != _deviceId) {
          _hear(LiveHere(device));
        }
      })
      ..onPresenceLeave((payload) {
        final device = payload.key;
        if (device != _deviceId) {
          _hear(LiveGone(device));
        }
      })
      ..onBroadcast(
        event: 'left',
        callback: (payload) {
          final (device, closed) = (payload['device'], payload['closed']);
          if (device is String && device != _deviceId) {
            _hear(LiveLeft(device, closed: closed == true));
          }
        },
      )
      ..onBroadcast(
        event: 'moved',
        callback: (payload) {
          final device = payload['device'];
          if (device is String && device != _deviceId) {
            _hear(LiveMoved(device));
          }
        },
      )
      ..onBroadcast(
        event: 'changed',
        callback: (payload) {
          final (device, script, position) = (
            payload['device'],
            payload['script'],
            payload['position'],
          );
          if (device is String &&
              script is String &&
              position is num &&
              device != _deviceId) {
            _hear(LiveChanged(device, script, position.toInt()));
          }
        },
      )
      ..onBroadcast(
        event: 'pushed',
        callback: (payload) {
          final (device, position) = (payload['device'], payload['position']);
          if (device is String && position is num && device != _deviceId) {
            _hear(
              LivePushed(
                device,
                position.toInt(),
                batch: _batchFrom(position.toInt(), payload['batch']),
                place: switch (payload['place']) {
                  final String place => place,
                  _ => null,
                },
              ),
            );
          }
        },
      )
      ..onBroadcast(
        event: 'place',
        callback: (payload) {
          final (device, place) = (payload['device'], payload['place']);
          if (device is String && device != _deviceId) {
            _hear(LivePlace(device, place is String ? place : null));
          }
        },
      );
  }

  final RealtimeChannel _channel;
  final String _deviceId;
  late final _messages = StreamController<LiveMessage>.broadcast(
    onListen: _passOnEarly,
  );

  /// What was heard before anyone listened, null once someone has. The
  /// channel says who is on it while it is still being joined, before the
  /// caller has it to listen to.
  List<LiveMessage>? _early = [];

  void _passOnEarly() {
    final early = _early;
    _early = null;
    early?.forEach(_hear);
  }

  /// Passes [message] on, unless this device left meanwhile: what was on
  /// its way then still arrives.
  void _hear(LiveMessage message) {
    if (_early case final early?) {
      early.add(message);
    } else if (!_messages.isClosed) {
      _messages.add(message);
    }
  }

  /// The batch a notice carries, or null when it has none or it is not one
  /// this app sent: the notice still says to pull.
  static CommittedBatch? _batchFrom(int position, Object? batch) {
    if (batch is! Map) return null;
    final (id, peer, framing, change, payload) = (
      batch['id'],
      batch['peer'],
      batch['framing'],
      batch['change'],
      batch['payload'],
    );
    if (id is! String ||
        peer is! String ||
        framing is! num ||
        change is! num ||
        payload is! String) {
      return null;
    }
    try {
      return CommittedBatch(
        position: position,
        batchId: id,
        peerId: peer,
        framingVersion: framing.toInt(),
        changeVersion: change.toInt(),
        payload: base64Decode(payload),
      );
    } on FormatException {
      return null;
    }
  }

  final _joined = Completer<void>();

  /// Joins, or fails with why it was refused.
  Future<void> subscribe() {
    _channel.subscribe((status, error) {
      switch (status) {
        case RealtimeSubscribeStatus.subscribed:
          if (!_joined.isCompleted) _joined.complete();
          unawaited(
            _channel
                .track({'device': _deviceId})
                .then<void>((_) {}, onError: (_) {}),
          );
        case RealtimeSubscribeStatus.channelError ||
            RealtimeSubscribeStatus.timedOut:
          final failure = error is RealtimeSubscribeException
              ? CloudAccessDenied('$error')
              : CloudUnavailable('${error ?? status.name}');
          if (!_joined.isCompleted) {
            _joined.completeError(failure);
            unawaited(_channel.unsubscribe());
          } else if (!_messages.isClosed) {
            _messages.addError(failure);
          }
        case RealtimeSubscribeStatus.closed:
          if (!_joined.isCompleted) {
            _joined.completeError(const CloudUnavailable('channel closed'));
          }
          unawaited(_messages.close());
      }
    });
    return _joined.future;
  }

  @override
  Stream<LiveMessage> get messages => _messages.stream;

  @override
  Future<void> send(LiveMessage message) async {
    final (event, payload) = switch (message) {
      LivePushed(:final position, :final batch, :final place) => (
        'pushed',
        {
          'device': _deviceId,
          'position': position,
          'place': ?place,
          if (batch != null)
            'batch': {
              'id': batch.batchId,
              'peer': batch.peerId,
              'framing': batch.framingVersion,
              'change': batch.changeVersion,
              'payload': base64Encode(batch.payload),
            },
        },
      ),
      LivePlace(:final place) => (
        'place',
        {'device': _deviceId, 'place': place},
      ),
      LiveLeft(:final closed) => (
        'left',
        {'device': _deviceId, 'closed': closed},
      ),
      LiveMoved() => ('moved', {'device': _deviceId}),
      LiveChanged(:final scriptId, :final position) => (
        'changed',
        {'device': _deviceId, 'script': scriptId, 'position': position},
      ),
      // Presence says these, not the device.
      LiveHere() || LiveGone() => (null, null),
    };
    if (event == null) return;
    try {
      await _channel.sendBroadcastMessage(event: event, payload: payload!);
    } catch (_) {
      // A lost notice costs speed only: the next round pulls anyway.
    }
  }

  @override
  Future<void> leave() async {
    try {
      await _channel.unsubscribe();
    } catch (_) {
      // Leaving a channel that already failed.
    }
    if (!_messages.isClosed) await _messages.close();
  }
}
