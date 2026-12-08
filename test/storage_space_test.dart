import 'package:encrypted_sync/cloud/cloud_types.dart';
import 'package:encrypted_sync/testing/fake_cloud.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('the fuller of the two shares counts', () {
    const use = CloudStorageUse(
      activeBytes: 95,
      activeQuota: 100,
      usedBytes: 200,
      quota: 1000,
    );
    expect(use.activeNearlyFull, isTrue);
    expect(use.nearlyFull, isFalse);
    expect(use.fullness, closeTo(0.95, 1e-9));
  });

  test('a book asked to go cold is marked for the archive', () async {
    final server = FakeServer();
    final cloud = FakeCloud(server, 'alice');
    await cloud.claimProject('p', 'Library');
    await cloud.addScript('s', 'p', 'Book');
    await cloud.requestArchive('s');
    expect(server.scripts['s']!.archiveRequestedAt, isNotNull);
    expect((await cloud.storageUse()).quota, 1024 * 1024 * 1024);
  });
}
