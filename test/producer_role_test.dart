// The producer: a project member who writes its production plans and
// reads the rest, as the cloud's script_role gives it.
import 'package:encrypted_sync/cloud/cloud_types.dart';
import 'package:encrypted_sync/testing/fake_cloud.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('roles rank viewer, producer, editor, owner', () {
    expect(CloudRole.parse('producer'), CloudRole.producer);
    expect(CloudRole.producer.atLeast(CloudRole.viewer), isTrue);
    expect(CloudRole.producer.atLeast(CloudRole.editor), isFalse);
    expect(
      CloudRole.parse('director'),
      CloudRole.viewer,
      reason: 'a role a newer cloud added reads as view only',
    );
  });

  test('a producer edits plans and views the scripts', () async {
    final server = FakeServer();
    final owner = FakeCloud(server, 'alice');
    await owner.claimProject('p', 'Series');
    await owner.addScript('pilot', 'p', 'Pilot');
    await owner.addScript('plan', 'p', 'Production', production: true);

    server.roles['bob'] = CloudRole.producer;
    final producer = FakeCloud(server, 'bob');
    final roles = {
      for (final s in await producer.scripts()) s.id: s.role,
    };
    expect(roles, {'pilot': CloudRole.viewer, 'plan': CloudRole.editor});

    await expectLater(
      producer.addScript('notes', 'p', 'Notes'),
      throwsA(isA<CloudAccessDenied>()),
      reason: 'no new files',
    );
    await producer.addScript('plan2', 'p', 'Production', production: true);
    await expectLater(
      producer.addScript('pilot', 'p', 'Pilot', production: true),
      throwsA(isA<CloudAccessDenied>()),
      reason: 'naming a script does not make it theirs to write',
    );
    expect(server.scripts['pilot']!.production, isFalse);
  });
}
