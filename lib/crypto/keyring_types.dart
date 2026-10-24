import 'dart:typed_data';

/// Where this device stands with the account key.
enum AccountKeyState {
  /// The key is here: scripts can be read and written.
  unlocked,

  /// The account has no key yet: this is its first device, and [Keyring.setUp]
  /// makes one and gives the recovery code.
  needsSetUp,

  /// The account has a key, but not here: another device approves this one,
  /// or the recovery code unlocks it.
  needsUnlock,
}

/// How far a device asking for the account key got.
enum ApprovalStep {
  /// No other device has started comparing codes with it.
  waiting,

  /// Another device has: both show [ApprovalProgress.code].
  comparing,

  /// Approved: the account key is here.
  unlocked,

  /// Turned away, or never asked.
  declined,

  /// The other device started over, so this one asks again with a new key.
  restart,
}

/// Where this device's request for the account key stands.
class ApprovalProgress {
  const ApprovalProgress.waiting() : step = ApprovalStep.waiting, code = null;
  const ApprovalProgress.comparing(String this.code)
    : step = ApprovalStep.comparing;
  const ApprovalProgress.unlocked() : step = ApprovalStep.unlocked, code = null;
  const ApprovalProgress.declined() : step = ApprovalStep.declined, code = null;
  const ApprovalProgress.restart() : step = ApprovalStep.restart, code = null;

  final ApprovalStep step;

  /// The six digits both devices show, while [ApprovalStep.comparing].
  final String? code;
}

/// A version of a project's or a script's key.
class VersionedKey {
  const VersionedKey(this.version, this.key);

  final int version;
  final Uint8List key;
}
