import 'dart:async';

import 'package:encrypted_sync/cloud/cloud_services.dart';
import 'package:encrypted_sync/cloud/cloud_types.dart';

/// The relay's part of the cloud in memory, with the rules of
/// anttila_supabase's `supabase/migrations/20261024150000_relay.sql`.
class FakeRelayServer {
  /// Each account's registered devices, by id: removed or not.
  final devices = <String, Map<String, bool>>{};

  /// Pairings by account, app and relay.
  final pairings = <(String, String), Map<String, RelayPairing>>{};

  /// The joined channels by account and app.
  final channels = <(String, String), List<FakeRelayChannel>>{};

  /// What every channel carried, in order.
  final sent = <RelayWire>[];

  /// Messages matching this are lost on the way.
  bool Function(RelayWire wire)? drop;

  /// Fails every channel [userId] has joined, as a dropped connection does.
  void failChannels(String userId) {
    for (final MapEntry(key: (user, _), value: joined) in channels.entries) {
      if (user != userId) continue;
      for (final channel in List.of(joined)) {
        channel._fail(const CloudUnavailable('connection lost'));
      }
    }
  }

  /// Takes device [deviceId] of [userId] off the list: it is unpaired from
  /// every app, and leaves the channels.
  void removeDevice(String userId, String deviceId) {
    devices[userId]?[deviceId] = true;
    for (final MapEntry(key: (user, _), value: byRelay) in pairings.entries) {
      if (user == userId) byRelay.remove(deviceId);
    }
    for (final MapEntry(key: (user, _), value: joined) in channels.entries) {
      if (user != userId) continue;
      for (final channel in [...joined.where((c) => c.deviceId == deviceId)]) {
        channel._fail(const CloudAccessDenied('this device was signed out'));
      }
    }
  }
}

/// One account's view of a [FakeRelayServer].
class FakeRelayCloud implements CloudRelay {
  FakeRelayCloud(this.server, this.userId);

  final FakeRelayServer server;
  final String userId;

  Map<String, RelayPairing> _pairings(String app) =>
      server.pairings[(userId, app)] ??= {};

  RelayPairing _waiting(String app, String deviceId, String publicKey) {
    final pairing = _pairings(app)[deviceId];
    if (pairing == null || pairing.publicKey != publicKey) {
      throw const CloudConflict('the request changed or was withdrawn');
    }
    return pairing;
  }

  @override
  Future<DeviceRegistration> registerRelay(
    String deviceId,
    DevicePlatform platform, {
    String? appVersion,
  }) async {
    final devices = server.devices[userId] ??= {};
    if (devices[deviceId] == true) throw const CloudGone('removed');
    devices[deviceId] = false;
    return DeviceRegistration(number: devices.length);
  }

  @override
  Future<void> requestRelayKey(
    String app,
    String deviceId,
    String publicKey, {
    required String commitment,
    String name = '',
  }) async {
    if (server.devices[userId]?[deviceId] != false) {
      throw const CloudNotFound('register the device first');
    }
    final existing = _pairings(app)[deviceId];
    if (existing != null &&
        existing.publicKey == publicKey &&
        existing.commitment == commitment) {
      return;
    }
    _pairings(app)[deviceId] = RelayPairing(
      deviceId: deviceId,
      publicKey: publicKey,
      commitment: commitment,
      name: name,
      requestedAt: DateTime.now(),
    );
  }

  @override
  Future<void> offerRelayNonce(
    String app,
    String deviceId,
    String publicKey,
    String nonce,
    String accountKey,
  ) async {
    final pairing = _waiting(app, deviceId, publicKey);
    if (pairing.isPaired) {
      throw const CloudConflict('the request changed or was withdrawn');
    }
    _pairings(app)[deviceId] = RelayPairing(
      deviceId: deviceId,
      publicKey: publicKey,
      commitment: pairing.commitment,
      name: pairing.name,
      requestedAt: pairing.requestedAt,
      accountKey: accountKey,
      approverNonce: nonce,
    );
  }

  @override
  Future<void> revealRelayNonce(
    String app,
    String deviceId,
    String publicKey,
    String approverNonce,
    String nonce,
  ) async {
    final pairing = _waiting(app, deviceId, publicKey);
    if (pairing.isPaired || pairing.approverNonce != approverNonce) {
      throw const CloudConflict('the request changed or was withdrawn');
    }
    _pairings(app)[deviceId] = RelayPairing(
      deviceId: deviceId,
      publicKey: publicKey,
      commitment: pairing.commitment,
      name: pairing.name,
      requestedAt: pairing.requestedAt,
      accountKey: pairing.accountKey,
      approverNonce: approverNonce,
      deviceNonce: nonce,
    );
  }

  @override
  Future<List<RelayPairing>> relayPairings(String app) async =>
      _pairings(app).values.toList();

  @override
  Future<void> answerRelayKey(
    String app,
    String deviceId,
    String publicKey,
    String sealedKey,
  ) async {
    final pairing = _waiting(app, deviceId, publicKey);
    if (pairing.deviceNonce == null) {
      throw const CloudConflict('the request changed or was withdrawn');
    }
    _pairings(app)[deviceId] = RelayPairing(
      deviceId: deviceId,
      publicKey: publicKey,
      commitment: pairing.commitment,
      name: pairing.name,
      requestedAt: pairing.requestedAt,
      accountKey: pairing.accountKey,
      approverNonce: pairing.approverNonce,
      deviceNonce: pairing.deviceNonce,
      sealedKey: sealedKey,
    );
  }

  @override
  Future<void> clearRelayKey(String app, String deviceId) async =>
      _pairings(app).remove(deviceId);

  @override
  Future<RelayChannel> joinRelay(String app, {required String deviceId}) async {
    if (server.devices[userId]?[deviceId] == true) {
      throw const CloudAccessDenied('this device was signed out');
    }
    final joined = server.channels[(userId, app)] ??= [];
    final channel = FakeRelayChannel._(server, joined, deviceId);
    joined.add(channel);
    return channel;
  }
}

/// A joined relay channel of [FakeRelayCloud]: delivers at once, in order.
class FakeRelayChannel implements RelayChannel {
  FakeRelayChannel._(this._server, this._joined, this.deviceId);

  final FakeRelayServer _server;
  final List<FakeRelayChannel> _joined;
  final String deviceId;

  /// What this device announced, while it is on the channel as a relay.
  String? announced;

  final _messages = StreamController<RelayWire>.broadcast(sync: true);
  final _relays = StreamController<List<RelayPresent>>.broadcast(sync: true);

  @override
  Stream<RelayWire> get messages => _messages.stream;

  @override
  Stream<List<RelayPresent>> get relays => _relays.stream;

  @override
  List<RelayPresent> get present => _others();

  List<RelayPresent> _others() => [
    for (final other in _joined)
      if (other != this && other.announced != null)
        RelayPresent(other.deviceId, other.announced!),
  ];

  void _presenceChanged() {
    for (final channel in _joined) {
      if (!channel._relays.isClosed) channel._relays.add(channel._others());
    }
  }

  @override
  Future<void> send(RelayWire wire) async {
    if (!_joined.contains(this)) return;
    _server.sent.add(wire);
    if (_server.drop?.call(wire) ?? false) return;
    for (final other in List.of(_joined)) {
      if (other != this &&
          other.deviceId == wire.to &&
          !other._messages.isClosed) {
        other._messages.add(wire);
      }
    }
  }

  @override
  Future<void> announce(String info) async {
    announced = info;
    _presenceChanged();
  }

  @override
  Future<void> leave() async {
    _joined.remove(this);
    if (announced != null) _presenceChanged();
    await _messages.close();
    await _relays.close();
  }

  void _fail(CloudException error) {
    _joined.remove(this);
    if (announced != null) _presenceChanged();
    _messages.addError(error);
    unawaited(_messages.close());
    unawaited(_relays.close());
  }
}
