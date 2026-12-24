import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import '../cloud/cloud_services.dart';
import '../cloud/cloud_types.dart';
import '../crypto/content_cipher.dart';
import '../crypto/crypto_failure.dart';

/// The relay could not be reached, stopped answering, or a reply was lost
/// on the way.
class RelayUnavailable implements Exception {
  const RelayUnavailable(this.message);

  final String message;

  @override
  String toString() => 'RelayUnavailable: $message';
}

/// The relay ran the request and it failed there.
class RelayFailed implements Exception {
  const RelayFailed(this.message);

  final String message;

  @override
  String toString() => 'RelayFailed: $message';
}

/// A relay on an app's channel. [info] is what it announced (its name and
/// models, say), or null when it can't be read with this device's relay
/// key: a relay paired under an account key since replaced, which has to
/// be paired again.
class RelayHostInfo {
  const RelayHostInfo(this.deviceId, this.info);

  final String deviceId;
  final Map<String, Object?>? info;

  bool get isReadable => info != null;
}

/// What the request, reply, cancel and announcement messages of one app's
/// relay channel are sealed with, and bound to.
class _Seal {
  _Seal(this.key, {required this.app, required this.accountId});

  final Uint8List key;
  final String app;
  final String accountId;

  Uint8List _aad(String kind, List<Object?> parts) =>
      ContentCipher.bind('relay-$kind', [app, accountId, ...parts]);

  Future<String> seal(String kind, List<Object?> parts, Object? json) async =>
      base64Encode(
        await ContentCipher.encrypt(
          utf8.encode(jsonEncode(json)),
          key,
          aad: _aad(kind, parts),
        ),
      );

  /// The JSON in [sealed]; [CryptoFailure] for anything not sealed with
  /// this key for this place.
  Future<Object?> open(String kind, List<Object?> parts, String sealed) async {
    final Uint8List bytes;
    try {
      bytes = base64Decode(sealed);
    } on FormatException {
      throw const CryptoFailure('Damaged relay message');
    }
    final plain = await ContentCipher.decrypt(
      bytes,
      key,
      aad: _aad(kind, parts),
    );
    try {
      return jsonDecode(utf8.decode(plain));
    } on FormatException {
      throw const CryptoFailure('Damaged relay message');
    }
  }
}

/// The most of a sealed body one channel message carries; a larger one goes
/// in parts.
const relayPartLength = 96 * 1024;

/// The most parts a body may come in.
const _maxParts = 128;

List<String> _split(String body) => [
  for (var i = 0; i < body.length || i == 0; i += relayPartLength)
    body.substring(
      i,
      i + relayPartLength < body.length ? i + relayPartLength : body.length,
    ),
];

/// Puts bodies sent in parts together again, by sender, request and
/// sequence number.
class _Parts {
  final _pending = <(String, String, RelayWireKind, int), List<String?>>{};

  /// The whole body once [wire] completes it, else null.
  String? add(RelayWire wire) {
    if (wire.parts == 1 && wire.part == 0) return wire.body;
    if (wire.parts < 1 ||
        wire.parts > _maxParts ||
        wire.part < 0 ||
        wire.part >= wire.parts) {
      return null;
    }
    final key = (wire.from, wire.requestId, wire.kind, wire.seq);
    final parts = _pending[key] ??= List<String?>.filled(wire.parts, null);
    if (parts.length != wire.parts) return null;
    parts[wire.part] = wire.body;
    if (parts.contains(null)) return null;
    _pending.remove(key);
    return parts.join();
  }

  void forget(String from, String requestId) =>
      _pending.removeWhere((key, _) => key.$1 == from && key.$2 == requestId);
}

/// The app's end of the relay: sees the paired relays on the channel and
/// sends them requests. The requests and replies are JSON the caller
/// chooses (multi_provider_ai's relay protocol); the channel sees only
/// ciphertext.
class RelayClient {
  RelayClient(
    this.channel,
    Uint8List relayKey, {
    required String app,
    required String accountId,
    required this.deviceId,
    this.quietLimit = const Duration(seconds: 30),
    String Function()? newRequestId,
  }) : _seal = _Seal(relayKey, app: app, accountId: accountId),
       _newRequestId = newRequestId ?? _randomId {
    _relaysSubscription = channel.relays.listen(
      (relays) => _reading = _reading.then((_) => _readRelays(relays)),
    );
    _reading = _readRelays(channel.present);
  }

  /// Presence is read one change at a time, so the last one stands.
  Future<void> _reading = Future.value();

  /// Done once the relays on the channel when it was joined are read.
  Future<void> get ready => _reading;

  final RelayChannel channel;
  final String deviceId;

  /// How long a request may go without a word from the relay (it sends
  /// one every few seconds while it works) before it counts as lost.
  final Duration quietLimit;

  final _Seal _seal;
  final String Function() _newRequestId;
  late final StreamSubscription<List<RelayPresent>> _relaysSubscription;

  final _hosts = StreamController<List<RelayHostInfo>>.broadcast();
  List<RelayHostInfo> _current = const [];

  /// The relays on the channel now.
  List<RelayHostInfo> get hosts => _current;

  /// The relays on the channel, each time that changes.
  Stream<List<RelayHostInfo>> get hostChanges => _hosts.stream;

  Future<void> _readRelays(List<RelayPresent> relays) async {
    final hosts = [
      for (final relay in relays)
        RelayHostInfo(relay.deviceId, await _openInfo(relay)),
    ];
    _current = hosts;
    if (!_hosts.isClosed) _hosts.add(hosts);
  }

  Future<Map<String, Object?>?> _openInfo(RelayPresent relay) async {
    try {
      final info = await _seal.open('info', [relay.deviceId], relay.info);
      return info is Map ? Map<String, Object?>.from(info) : null;
    } on CryptoFailure {
      return null;
    }
  }

  /// Sends [request] to relay [host] and gives its replies, ending after
  /// the last. Cancelling the subscription withdraws the request.
  /// [RelayUnavailable] when the relay leaves or goes quiet, [RelayFailed]
  /// when it says the request failed.
  Stream<Map<String, Object?>> exchange(
    String host,
    Map<String, Object?> request,
  ) {
    final id = _newRequestId();
    final parts = _Parts();
    final waiting = <int, String>{};
    var next = 0;
    var ended = false;
    // Replies are opened one at a time, so their events keep their order.
    Future<void> opening = Future.value();
    StreamSubscription<RelayWire>? replies;
    StreamSubscription<List<RelayHostInfo>>? presence;
    Timer? quiet;
    late final StreamController<Map<String, Object?>> controller;

    Future<void> finish([Object? error]) async {
      if (ended) return;
      ended = true;
      quiet?.cancel();
      await replies?.cancel();
      await presence?.cancel();
      if (error != null) controller.addError(error);
      await controller.close();
    }

    void hearing() {
      quiet?.cancel();
      quiet = Timer(
        quietLimit,
        () => finish(const RelayUnavailable('The relay stopped answering')),
      );
    }

    Future<void> deliver() async {
      while (!ended && waiting.containsKey(next)) {
        final seq = next++;
        final Object? reply;
        try {
          reply = await _seal.open('reply', [
            host,
            deviceId,
            id,
            seq,
          ], waiting.remove(seq)!);
        } on CryptoFailure {
          return finish(const RelayUnavailable('A reply could not be read'));
        }
        if (reply is! Map) {
          return finish(const RelayUnavailable('A reply could not be read'));
        }
        for (final event in reply['events'] as List? ?? const []) {
          if (ended) return;
          if (event is Map) controller.add(Map<String, Object?>.from(event));
        }
        if (reply['error'] case final String message) {
          return finish(RelayFailed(message));
        }
        if (reply['last'] == true) return finish();
      }
    }

    controller = StreamController<Map<String, Object?>>(
      onListen: () async {
        if (!_current.any((h) => h.deviceId == host)) {
          return finish(const RelayUnavailable('The relay is offline'));
        }
        presence = hostChanges.listen((hosts) {
          if (!hosts.any((h) => h.deviceId == host)) {
            unawaited(finish(const RelayUnavailable('The relay went offline')));
          }
        });
        replies = channel.messages.listen(
          (wire) {
            if (wire.from != host ||
                wire.requestId != id ||
                wire.kind != RelayWireKind.reply) {
              return;
            }
            hearing();
            final body = parts.add(wire);
            if (body == null || wire.seq < next) return;
            waiting[wire.seq] = body;
            opening = opening.then((_) => deliver());
          },
          onError: (Object error) =>
              finish(RelayUnavailable('The relay channel failed: $error')),
          onDone: () =>
              finish(const RelayUnavailable('The relay channel closed')),
        );
        hearing();
        final body = await _seal.seal('request', [deviceId, host, id], request);
        final pieces = _split(body);
        for (final (i, piece) in pieces.indexed) {
          if (ended) return;
          await channel.send(
            RelayWire(
              kind: RelayWireKind.request,
              from: deviceId,
              to: host,
              requestId: id,
              body: piece,
              part: i,
              parts: pieces.length,
            ),
          );
        }
      },
      onCancel: () async {
        final withdrawn = !ended;
        // Ended first, so no part of the request follows its cancel.
        await finish();
        if (withdrawn) {
          await channel.send(
            RelayWire(
              kind: RelayWireKind.cancel,
              from: deviceId,
              to: host,
              requestId: id,
              body: await _seal.seal('cancel', [deviceId, host, id], null),
            ),
          );
        }
      },
    );
    return controller.stream;
  }

  Future<void> close() async {
    await _relaysSubscription.cancel();
    await _hosts.close();
  }
}

/// Runs one relay request: gives the replies to [request], ending after
/// the last. Cancelling the subscription withdraws it.
typedef RelayHandler =
    Stream<Map<String, Object?>> Function(Map<String, Object?> request);

/// The relay's end: announces it on the channel and answers the requests
/// sent to it with [handler], gathering replies into a few messages a
/// second, since the channel limits how many it carries.
class RelayServer {
  RelayServer(
    this.channel,
    Uint8List relayKey, {
    required String app,
    required String accountId,
    required this.deviceId,
    required this.handler,
    this.gather = const Duration(milliseconds: 100),
    this.heartbeat = const Duration(seconds: 10),
  }) : _seal = _Seal(relayKey, app: app, accountId: accountId) {
    _subscription = channel.messages.listen(
      (wire) => unawaited(_heard(wire)),
      // Whoever joined the channel watches it fail and joins again.
      onError: (Object _) {},
    );
  }

  final RelayChannel channel;
  final String deviceId;
  final RelayHandler handler;

  /// How long replies are gathered before they are sent.
  final Duration gather;

  /// How often a request still running says so.
  final Duration heartbeat;

  final _Seal _seal;
  late final StreamSubscription<RelayWire> _subscription;
  final _parts = _Parts();
  final _running = <(String, String), _Running>{};

  /// Recent request ids, so a request heard twice runs once.
  final _seen = <(String, String)>{};

  /// Shows this relay on the channel with [info] (its name and models).
  Future<void> announce(Map<String, Object?> info) async =>
      channel.announce(await _seal.seal('info', [deviceId], info));

  Future<void> _heard(RelayWire wire) async {
    final key = (wire.from, wire.requestId);
    switch (wire.kind) {
      case RelayWireKind.request:
        final body = _parts.add(wire);
        if (body == null || _seen.contains(key)) return;
        final Object? request;
        try {
          request = await _seal.open('request', [
            wire.from,
            deviceId,
            wire.requestId,
          ], body);
        } on CryptoFailure {
          return;
        }
        if (request is! Map || _seen.contains(key)) return;
        _see(key);
        _running[key] = _Running(
          this,
          wire.from,
          wire.requestId,
          handler(Map<String, Object?>.from(request)),
        );
      case RelayWireKind.cancel:
        try {
          await _seal.open('cancel', [
            wire.from,
            deviceId,
            wire.requestId,
          ], wire.body);
        } on CryptoFailure {
          return;
        }
        _parts.forget(wire.from, wire.requestId);
        // One still being opened isn't to run after this.
        _see(key);
        await _running.remove(key)?.cancel();
      case RelayWireKind.reply:
        return;
    }
  }

  void _see((String, String) key) {
    _seen.add(key);
    if (_seen.length > 1000) _seen.remove(_seen.first);
  }

  Future<void> close() async {
    await _subscription.cancel();
    for (final running in _running.values.toList()) {
      await running.cancel();
    }
    _running.clear();
  }
}

/// One request the relay is answering.
class _Running {
  _Running(
    this.server,
    this.to,
    this.requestId,
    Stream<Map<String, Object?>> replies,
  ) {
    _subscription = replies.listen(
      (reply) {
        _gathered.add(reply);
        _flushTimer ??= Timer(server.gather, () => unawaited(_flush()));
      },
      onError: (Object error) => unawaited(_end(error: '$error')),
      onDone: () => unawaited(_end()),
    );
    _beat = Timer.periodic(server.heartbeat, (_) {
      if (_gathered.isEmpty) unawaited(_flush());
    });
  }

  final RelayServer server;
  final String to;
  final String requestId;
  late final StreamSubscription<Map<String, Object?>> _subscription;
  late final Timer _beat;
  Timer? _flushTimer;
  final _gathered = <Map<String, Object?>>[];
  var _seq = 0;
  var _done = false;

  /// Sends are kept in order: each waits for the one before.
  Future<void> _sending = Future.value();

  Future<void> _flush({bool last = false, String? error}) {
    _flushTimer?.cancel();
    _flushTimer = null;
    final events = List.of(_gathered);
    _gathered.clear();
    final seq = _seq++;
    return _sending = _sending.then((_) async {
      final body = await server._seal.seal(
        'reply',
        [server.deviceId, to, requestId, seq],
        {'events': events, if (last) 'last': true, 'error': ?error},
      );
      final pieces = _split(body);
      for (final (i, piece) in pieces.indexed) {
        await server.channel.send(
          RelayWire(
            kind: RelayWireKind.reply,
            from: server.deviceId,
            to: to,
            requestId: requestId,
            body: piece,
            seq: seq,
            part: i,
            parts: pieces.length,
          ),
        );
      }
    });
  }

  Future<void> _end({String? error}) async {
    if (_done) return;
    _done = true;
    _beat.cancel();
    server._running.remove((to, requestId));
    await _flush(last: true, error: error);
  }

  /// Withdrawn by the app: stop, and send nothing more.
  Future<void> cancel() async {
    _done = true;
    _beat.cancel();
    _flushTimer?.cancel();
    // Not waited for: a handler stuck in a slow local call ends when it
    // next can.
    unawaited(_subscription.cancel());
  }
}

String _randomId() => [
  for (final byte in ContentCipher.randomBytes(16))
    byte.toRadixString(16).padLeft(2, '0'),
].join();
