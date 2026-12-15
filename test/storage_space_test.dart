import 'package:encrypted_sync/cloud/cloud_types.dart';
import 'package:encrypted_sync/testing/fake_cloud.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('the space warns at 80%, stops pictures at 90%, text at 100%', () {
    CloudStorageUse use(int used, {int files = 0}) => CloudStorageUse(
      activeBytes: 95,
      activeQuota: 100,
      usedBytes: used,
      quota: 1000,
      fileBytes: files,
    );
    expect(use(200).activeNearlyFull, isTrue);
    expect(use(200).nearlyFull, isFalse);
    expect(use(200).fullness, closeTo(0.2, 1e-9));
    expect(use(800).nearlyFull, isTrue);
    expect(use(800).picturesStopped, isFalse);
    expect(use(900).picturesStopped, isTrue);
    expect(use(900).pictureLimit, 900);
    // Pictures don't count against text: a pool past its space with
    // pictures still takes edits.
    expect(use(1100, files: 600).full, isFalse);
    expect(use(1100, files: 600).textBytes, 500);
    expect(use(1000).full, isTrue);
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
