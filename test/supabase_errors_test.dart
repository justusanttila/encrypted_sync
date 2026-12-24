import 'dart:convert';

import 'package:encrypted_sync/cloud/cloud_types.dart';
import 'package:encrypted_sync/cloud/supabase_cloud.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:supabase/supabase.dart'
    show AuthClientOptions, PostgrestClientOptions, SupabaseClient;

/// What asking whether a project is there throws when the server answers
/// with [status] and the error [code].
Future<Object?> _thrown(int status, String code) async {
  final client = SupabaseClient(
    'http://localhost',
    'key',
    authOptions: const AuthClientOptions(autoRefreshToken: false),
    postgrestOptions: const PostgrestClientOptions(retryEnabled: false),
    httpClient: MockClient(
      (request) async => http.Response(
        jsonEncode({'code': code, 'message': 'no'}),
        status,
        request: request,
        headers: {'content-type': 'application/json'},
      ),
    ),
  );
  try {
    await SupabaseCloud(client, appSchema: 'slugger').hasProject('p1');
    return null;
  } catch (error) {
    return error;
  } finally {
    await client.dispose();
  }
}

void main() {
  test('what passes by itself counts as the cloud out of reach', () async {
    for (final (status, code) in [
      (503, 'PGRST000'),
      (503, 'PGRST001'),
      (503, 'PGRST002'),
      (504, 'PGRST003'),
      (500, '40001'),
      (500, '40P01'),
      (500, '53300'),
      (500, '55P03'),
      (500, '57014'),
    ]) {
      expect(
        await _thrown(status, code),
        isA<CloudUnavailable>(),
        reason: code,
      );
    }
  });

  test(
    'an expired session is tried again, not taken for access lost',
    () async {
      expect(await _thrown(401, 'PGRST303'), isA<CloudUnavailable>());
      expect(await _thrown(401, 'PGRST301'), isA<CloudAccessDenied>());
    },
  );
}
