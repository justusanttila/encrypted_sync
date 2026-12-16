import 'package:encrypted_sync/cloud/cloud_types.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('a sync log line goes as its time in UTC, its script and its words, '
      'cut to what the cloud keeps', () {
    final line = SyncLogLine(
      at: DateTime.utc(2026, 12, 16, 16, 5, 1),
      scriptId: 'd4db70cb-0000-4000-8000-000000000000',
      line: 'x' * (SyncLogLine.maxLength + 20),
    );
    final json = line.toJson();
    expect(json['at'], '2026-12-16T16:05:01.000Z');
    expect(json['script'], 'd4db70cb-0000-4000-8000-000000000000');
    expect((json['line']! as String).length, SyncLogLine.maxLength);

    expect(
      SyncLogLine(at: DateTime.utc(2026), line: 'round').toJson()['script'],
      isNull,
    );
  });
}
