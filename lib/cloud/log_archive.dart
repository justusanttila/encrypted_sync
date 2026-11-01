import 'dart:typed_data';

import 'cloud_types.dart';

/// A stretch of a script's log that the cloud moved out of its database
/// into Storage once nobody had written in the script for a while (Phase
/// 5G). The server's archive function writes it without reading the
/// batches: they come back exactly as they were committed.
///
/// The format, shared with anttila_supabase's
/// `supabase/functions/archive-idle`: "SLA1", then
/// per batch, big-endian, its position (int64), batch and peer ids (16
/// bytes each), framing and change versions (uint16 each), whether a viewer
/// committed it (one byte), the payload's length (uint32) and the payload.
abstract final class LogArchive {
  static const _magic = [0x53, 0x4c, 0x41, 0x31];

  /// The batches of an archive, oldest first. Anything else is a
  /// [FormatException]: an archive in a format this build cannot read.
  static List<CommittedBatch> decode(Uint8List bytes) {
    if (bytes.length < 4 ||
        bytes[0] != _magic[0] ||
        bytes[1] != _magic[1] ||
        bytes[2] != _magic[2] ||
        bytes[3] != _magic[3]) {
      throw const FormatException('Not a log archive this build can read');
    }
    final view = ByteData.sublistView(bytes);
    final batches = <CommittedBatch>[];
    var at = 4;
    while (at < bytes.length) {
      if (at + 49 > bytes.length) {
        throw const FormatException('A log archive ends inside a batch');
      }
      final length = view.getUint32(at + 45);
      if (at + 49 + length > bytes.length) {
        throw const FormatException('A log archive ends inside a batch');
      }
      batches.add(
        CommittedBatch(
          position: view.getInt64(at),
          batchId: _uuid(bytes, at + 8),
          peerId: _uuid(bytes, at + 24),
          framingVersion: view.getUint16(at + 40),
          changeVersion: view.getUint16(at + 42),
          byViewer: bytes[at + 44] != 0,
          payload: Uint8List.fromList(bytes.sublist(at + 49, at + 49 + length)),
        ),
      );
      at += 49 + length;
    }
    return batches;
  }

  /// [batches] as an archive, as the server's function writes them.
  static Uint8List encode(List<CommittedBatch> batches) {
    final out = BytesBuilder(copy: false)..add(_magic);
    for (final batch in batches) {
      final head = ByteData(49)
        ..setInt64(0, batch.position)
        ..setUint16(40, batch.framingVersion)
        ..setUint16(42, batch.changeVersion)
        ..setUint8(44, batch.byViewer ? 1 : 0)
        ..setUint32(45, batch.payload.length);
      final bytes = head.buffer.asUint8List();
      bytes.setAll(8, _uuidBytes(batch.batchId));
      bytes.setAll(24, _uuidBytes(batch.peerId));
      out
        ..add(bytes)
        ..add(batch.payload);
    }
    return out.takeBytes();
  }

  static String _uuid(Uint8List bytes, int at) {
    final hex = [
      for (var i = at; i < at + 16; i++)
        bytes[i].toRadixString(16).padLeft(2, '0'),
    ].join();
    return '${hex.substring(0, 8)}-${hex.substring(8, 12)}-'
        '${hex.substring(12, 16)}-${hex.substring(16, 20)}-${hex.substring(20)}';
  }

  static List<int> _uuidBytes(String uuid) {
    final hex = uuid.replaceAll('-', '');
    if (hex.length != 32) throw FormatException('Not a uuid: $uuid');
    return [
      for (var i = 0; i < 32; i += 2)
        int.parse(hex.substring(i, i + 2), radix: 16),
    ];
  }
}
