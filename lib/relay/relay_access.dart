import 'dart:async';

import '../cloud/cloud_services.dart';
import '../cloud/cloud_types.dart';
import '../crypto/keyring.dart';
import 'relay_pairing.dart';
import 'relay_session.dart';

/// An app's way to its relays: joins the app's relay channel when first
/// needed and stays on it, lists the relays there, picks the one to send
/// a request to, and pairs new ones. It joins again after the channel
/// failed, or once the account key was replaced, since the relay key comes
/// from it.
class RelayAccess {
  RelayAccess(this.relay, this.keyring, {required this.app})
    : approval = RelayApproval(relay, keyring, app: app);

  final CloudRelay relay;
  final Keyring keyring;

  /// The app, as the relay channel names it (`slugger`).
  final String app;

  /// Pairing relays with the app.
  final RelayApproval approval;

  Future<_Joined>? _joining;
  bool _closed = false;

  /// The client on the app's channel, joined if it wasn't. Throws
  /// [StateError] while the account key is locked, and the cloud's
  /// exception when the channel is refused or out of reach.
  Future<RelayClient> client() async {
    if (_closed) throw StateError('The relay access was closed');
    final accountKey = keyring.publicKey;
    if (accountKey == null) throw StateError('The account key is locked');
    final joining = _joining;
    if (joining != null) {
      try {
        final joined = await joining;
        if (!joined.failed && joined.accountKey == accountKey) {
          return joined.client;
        }
        if (identical(_joining, joining)) {
          _joining = null;
          await joined.close();
        }
      } catch (_) {
        if (identical(_joining, joining)) _joining = null;
      }
    }
    final next = _joining ??= _join(accountKey);
    return (await next).client;
  }

  Future<_Joined> _join(String accountKey) async {
    final key = await keyring.relayKey(app);
    final channel = await relay.joinRelay(app, deviceId: keyring.deviceId);
    final client = RelayClient(
      channel,
      key,
      app: app,
      accountId: keyring.accountId,
      deviceId: keyring.deviceId,
    );
    final joined = _Joined(channel, client, accountKey);
    await client.ready;
    return joined;
  }

  /// The relays on the channel now, joining it if needed.
  Future<List<RelayHostInfo>> hosts() async {
    final joined = await client();
    // Changes heard are still being opened.
    await joined.ready;
    return joined.hosts;
  }

  /// The relay to send a request to: [preferred] when it is on the channel
  /// and readable, otherwise the first readable one, or null when none is.
  Future<RelayHostInfo?> pick({String? preferred}) async {
    final readable = [
      for (final host in await hosts())
        if (host.isReadable) host,
    ];
    for (final host in readable) {
      if (host.deviceId == preferred) return host;
    }
    return readable.firstOrNull;
  }

  /// Leaves the channel; nothing more can be sent through it.
  Future<void> close() async {
    _closed = true;
    final joining = _joining;
    _joining = null;
    try {
      await (await joining)?.close();
    } catch (_) {
      // It never joined.
    }
  }
}

/// A joined channel and its client, until the channel fails.
class _Joined {
  _Joined(this.channel, this.client, this.accountKey) {
    _watch = channel.messages.listen(
      null,
      onError: (Object _) => failed = true,
      onDone: () => failed = true,
    );
  }

  final RelayChannel channel;
  final RelayClient client;

  /// The account key the relay key came from.
  final String accountKey;

  late final StreamSubscription<RelayWire> _watch;
  bool failed = false;

  Future<void> close() async {
    await _watch.cancel();
    await client.close();
    await channel.leave();
  }
}
