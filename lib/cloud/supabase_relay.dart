part of 'supabase_cloud.dart';

/// An app's relay channel for one account, `relay:<app>:<user id>`.
/// Realtime checks `identity.can_join_relay` when it is joined, so only the
/// account's own sign-ins hear it. Relays track their presence on it under
/// their device id, with what they announce.
class _SupabaseRelayChannel implements RelayChannel {
  _SupabaseRelayChannel(this._channel, this._deviceId) {
    _channel
      ..onPresenceSync((_) => _syncRelays())
      ..onBroadcast(
        event: 'relay',
        callback: (payload) {
          final wire = _wireFrom(payload);
          if (wire != null && wire.to == _deviceId && !_messages.isClosed) {
            _messages.add(wire);
          }
        },
      );
  }

  final RealtimeChannel _channel;
  final String _deviceId;
  final _messages = StreamController<RelayWire>.broadcast();
  final _relays = StreamController<List<RelayPresent>>.broadcast();

  void _syncRelays() {
    if (!_relays.isClosed) _relays.add(present);
  }

  @override
  List<RelayPresent> get present => [
    for (final state in _channel.presenceState())
      if (state.key != _deviceId)
        for (final presence in state.presences.take(1))
          if (presence.payload['info'] case final String info)
            RelayPresent(state.key, info),
  ];

  static RelayWire? _wireFrom(Map<String, dynamic> payload) {
    final kind = RelayWireKind.values.asNameMap()[payload['k']];
    final (from, to, id, body) = (
      payload['from'],
      payload['to'],
      payload['id'],
      payload['body'],
    );
    final (seq, part, parts) = (
      payload['seq'],
      payload['part'],
      payload['parts'],
    );
    if (kind == null ||
        from is! String ||
        to is! String ||
        id is! String ||
        body is! String ||
        seq is! num ||
        part is! num ||
        parts is! num) {
      return null;
    }
    return RelayWire(
      kind: kind,
      from: from,
      to: to,
      requestId: id,
      body: body,
      seq: seq.toInt(),
      part: part.toInt(),
      parts: parts.toInt(),
    );
  }

  final _joined = Completer<void>();

  /// Joins, or fails with why it was refused.
  Future<void> subscribe() {
    _channel.subscribe((status, error) {
      switch (status) {
        case RealtimeSubscribeStatus.subscribed:
          if (!_joined.isCompleted) _joined.complete();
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
          unawaited(_close());
      }
    });
    return _joined.future;
  }

  @override
  Stream<RelayWire> get messages => _messages.stream;

  @override
  Stream<List<RelayPresent>> get relays => _relays.stream;

  @override
  Future<void> send(RelayWire wire) async {
    try {
      await _channel.sendBroadcastMessage(
        event: 'relay',
        payload: {
          'k': wire.kind.name,
          'from': wire.from,
          'to': wire.to,
          'id': wire.requestId,
          'seq': wire.seq,
          'part': wire.part,
          'parts': wire.parts,
          'body': wire.body,
        },
      );
    } catch (_) {
      // Lost: the other side notices the gap or the silence.
    }
  }

  @override
  Future<void> announce(String info) async {
    try {
      await _channel.track({'info': info});
    } catch (_) {
      // Tracked again at the next announcement.
    }
  }

  @override
  Future<void> leave() async {
    try {
      await _channel.unsubscribe();
    } catch (_) {
      // Leaving a channel that already failed.
    }
    await _close();
  }

  Future<void> _close() async {
    if (!_messages.isClosed) await _messages.close();
    if (!_relays.isClosed) await _relays.close();
  }
}
