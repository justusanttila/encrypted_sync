// The Supabase live channel, against a server of the test's own that
// speaks Realtime's messages.
import 'dart:convert';
import 'dart:io';

import 'package:encrypted_sync/cloud/cloud_types.dart';
import 'package:encrypted_sync/cloud/supabase_cloud.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:supabase/supabase.dart' show SupabaseClient;

void main() {
  test('a device hears who was on the channel before it, however late it '
      'listens', () async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));
    server.listen((request) async {
      // Closed with the server.
      // ignore: close_sinks
      final socket = await WebSocketTransformer.upgrade(request);
      socket.listen((data) {
        final message = jsonDecode(data as String);
        // [join ref, ref, topic, event, payload], or the same by name in
        // the protocol's first version.
        final named = message is Map;
        final event = named ? message['event'] : (message as List)[3];
        if (event != 'phx_join') return;
        final topic = named ? message['topic'] : (message as List)[2];
        final ref = named ? message['ref'] : (message as List)[1];
        final joinRef = named ? message['join_ref'] : (message as List)[0];
        void answer(String event, Object payload, {bool reply = false}) =>
            socket.add(
              jsonEncode(
                named
                    ? {
                        'topic': topic,
                        'event': event,
                        'payload': payload,
                        'ref': reply ? ref : null,
                        'join_ref': joinRef,
                      }
                    : [joinRef, reply ? ref : null, topic, event, payload],
              ),
            );
        answer('phx_reply', {
          'status': 'ok',
          'response': {'postgres_changes': <Object>[]},
        }, reply: true);
        answer('presence_state', {
          'laptop': {
            'metas': [
              {'phx_ref': 'a', 'device': 'laptop'},
            ],
          },
        });
      });
    });

    final client = SupabaseClient('http://127.0.0.1:${server.port}', 'key');
    addTearDown(client.dispose);
    final channel = await SupabaseCloud(
      client,
      appSchema: 'slugger',
    ).join('s1', deviceId: 'phone');
    // What the server says next arrives before anyone listens.
    await Future<void>.delayed(const Duration(milliseconds: 100));
    final first = await channel.messages.first.timeout(
      const Duration(seconds: 2),
    );
    expect(first, isA<LiveHere>().having((m) => m.deviceId, 'who', 'laptop'));
  });
}
