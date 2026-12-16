import 'dart:async';
import 'dart:typed_data';

import '../cloud/cloud_services.dart';
import '../cloud/cloud_types.dart';
import 'content_cipher.dart';
import 'crypto_failure.dart';
import 'keyring.dart';
import 'personal_key.dart';
import 'sealing.dart';

part 'encrypted_cloud_directory.dart';
part 'encrypted_cloud_files.dart';
part 'encrypted_cloud_keys.dart';
part 'encrypted_cloud_live.dart';
part 'encrypted_cloud_personal.dart';
part 'encrypted_cloud_seen.dart';
part 'encrypted_cloud_store.dart';

// End-to-end encryption around the cloud. The sync engine keeps
// talking to a CloudDirectory, CloudDocumentStore and live transport as
// before; these wrappers encrypt what goes up and open what comes down, so
// the cloud keeps batches, baselines, titles and places it cannot read.
// What stays plain is what the cloud needs to do its work: ids, log
// positions, roles, sizes, which device wrote when, and each baseline's
// version vector (which peers wrote how much, never what).

/// The keys the wrappers encrypt with. Every method throws [CloudLocked]
/// when the key is not on this device.
abstract interface class ContentKeys {
  /// Whether the account key is here, so new keys can be made.
  bool get isUnlocked;

  /// The current version of a project's key, made when the project has none
  /// yet (by its owner).
  Future<VersionedKey> projectWriteKey(String projectId);

  /// Version [version] of a project's key.
  Future<Uint8List> projectReadKey(String projectId, int version);

  /// The script's key to write with: its newest version, once that is
  /// wrapped under the project's current key. A new version is made when
  /// the script has none yet, or the project's key changed since.
  Future<VersionedKey> scriptWriteKey(String scriptId);

  /// Version [version] of a script's key.
  Future<Uint8List> scriptReadKey(String scriptId, int version);

  /// Opens the script keys of [wanted], version by script id, all at once,
  /// so [scriptReadKey] then has them without asking the cloud for each.
  /// Best effort: never throws, and a key it could not open is read (or
  /// refused) by [scriptReadKey] as before.
  Future<void> openScriptKeys(Map<String, int> wanted);

  /// After script [scriptId] moved to project [projectId]: gives the
  /// project's members its keys.
  Future<void> scriptMoved(String scriptId, String projectId);

  /// What the cloud listed: the key versions there, so a key another device
  /// replaced is not written with again.
  void observe({
    Iterable<CloudProject> projects = const [],
    Iterable<CloudScript> scripts = const [],
  });

  /// On the project owner's devices: gives the project's keys to members
  /// who lack them, and makes a new key when someone who held the current
  /// one is no longer a member.
  Future<void> tendProject(String projectId);

  /// On the owner's device that shared project [projectId] with [userId]:
  /// certifies them as a member, and gives them the keys.
  Future<void> memberAdded(String projectId, String userId);

  /// On the owner's device that removed [userId] from project
  /// [projectId]: makes the project a new key without them, now or, should
  /// that fail, at a later round, whatever the cloud lists.
  Future<void> memberRemoved(String projectId, String userId);
}

/// Text kept encrypted in a text column: `K<key version>:E1:…`.
abstract final class SealedText {
  static final _pattern = RegExp(r'^K(\d+):(E1:.*)$', dotAll: true);

  static Future<String> seal(
    String text,
    VersionedKey key,
    Uint8List Function(int version) aad,
  ) async =>
      'K${key.version}:'
      '${await ContentCipher.encryptText(text, key.key, aad: aad(key.version))}';

  /// The key version [sealed] was written with, or null when it is not
  /// sealed text.
  static int? versionOf(String sealed) {
    final match = _pattern.firstMatch(sealed);
    return match == null ? null : int.parse(match.group(1)!);
  }

  static Future<String> open(
    String sealed,
    Uint8List key,
    Uint8List Function(int version) aad,
  ) async {
    final match = _pattern.firstMatch(sealed);
    if (match == null) throw const CryptoFailure('Not sealed text');
    final version = int.parse(match.group(1)!);
    return ContentCipher.decryptText(match.group(2)!, key, aad: aad(version));
  }
}

/// Runs [open] and gives null for whatever cannot be opened here; only
/// being offline goes through.
Future<T?> _orNull<T>(Future<T> Function() open) async {
  try {
    return await open();
  } on CloudUnavailable {
    rethrow;
  } on CloudException {
    return null;
  } on CryptoFailure {
    return null;
  }
}
