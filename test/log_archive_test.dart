import 'dart:typed_data';

import 'package:encrypted_sync/cloud/cloud_types.dart';
import 'package:encrypted_sync/cloud/log_archive.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  final batches = [
    CommittedBatch(
      position: 7,
      batchId: '0b7c2a4e-1f3d-4c5b-9a8e-0123456789ab',
      peerId: 'ffeeddcc-bbaa-4998-8776-655443322110',
      framingVersion: 2,
      changeVersion: 1,
      payload: Uint8List.fromList([0x1f, 0x8b, 1, 2, 3]),
    ),
    CommittedBatch(
      position: 1 << 40,
      batchId: '00000000-0000-4000-8000-000000000001',
      peerId: 'ffeeddcc-bbaa-4998-8776-655443322110',
      framingVersion: 2,
      changeVersion: 3,
      payload: Uint8List(0),
      byViewer: true,
    ),
  ];

  test('an archive gives back the batches exactly as committed', () {
    final bytes = LogArchive.encode(batches);
    expect(bytes.length, 4 + 49 * 2 + 5, reason: 'as archive_size() counts');
    final back = LogArchive.decode(bytes);
    expect(back, hasLength(2));
    for (var i = 0; i < 2; i++) {
      expect(back[i].position, batches[i].position);
      expect(back[i].batchId, batches[i].batchId);
      expect(back[i].peerId, batches[i].peerId);
      expect(back[i].framingVersion, batches[i].framingVersion);
      expect(back[i].changeVersion, batches[i].changeVersion);
      expect(back[i].byViewer, batches[i].byViewer);
      expect(back[i].payload, batches[i].payload);
    }
  });

  test('anything else is not read as an archive', () {
    final bytes = LogArchive.encode(batches);
    expect(
      () => LogArchive.decode(Uint8List.fromList([0x53, 0x4c, 0x41, 0x32])),
      throwsFormatException,
    );
    expect(
      () => LogArchive.decode(bytes.sublist(0, bytes.length - 1)),
      throwsFormatException,
    );
    expect(
      () => LogArchive.decode(bytes.sublist(0, 30)),
      throwsFormatException,
    );
  });
}
