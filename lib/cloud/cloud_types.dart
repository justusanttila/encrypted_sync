import 'dart:typed_data';

/// What an account may do with a cloud project or script. Ordered: a later
/// role can do everything an earlier one can.
enum CloudRole {
  /// Reads the script and keeps a checkpoint; writes nothing.
  viewer,

  /// A project member who writes its production plans and reads its other
  /// files as a viewer does (Slugger). The cloud gives them the role their
  /// files allow: editor of a plan, viewer of the rest; only the project
  /// and its people show them as producer.
  producer,

  /// Also writes the script: registers its devices and commits changes.
  editor,

  /// Also renames, moves, shares and deletes. One per script or project.
  owner;

  bool atLeast(CloudRole other) => index >= other.index;

  static CloudRole parse(String name) => switch (name) {
    'viewer' => viewer,
    'producer' => producer,
    'editor' => editor,
    'owner' => owner,
    // A role a newer cloud added: read only, which is always safe.
    _ => viewer,
  };
}

/// The signed-in account.
class CloudAccount {
  const CloudAccount({required this.id, this.email});

  final String id;
  final String? email;
}

/// A project as the cloud has it. A deleted project is still listed, with
/// [deletedAt], so a device that has it learns it is gone.
class CloudProject {
  const CloudProject({
    required this.id,
    required this.title,
    required this.ownerId,
    required this.role,
    required this.updatedAt,
    this.deletedAt,
    this.keyVersion,
  });

  final String id;
  final String title;
  final String ownerId;

  /// The signed-in account's role.
  final CloudRole role;

  final DateTime updatedAt;
  final DateTime? deletedAt;

  /// The current version of the project's key; null before it has one.
  final int? keyVersion;

  bool get isDeleted => deletedAt != null;
}

/// A script as the cloud has it. Its id is the script's local document id,
/// the same on every device. A script always belongs to a project, and is
/// synced and shared with it.
class CloudScript {
  const CloudScript({
    required this.id,
    required this.title,
    required this.projectId,
    required this.role,
    required this.lastPosition,
    required this.updatedAt,
    this.deletedAt,
    this.keyVersion,
    this.resetPosition = 0,
  });

  final String id;
  final String title;
  final String projectId;

  /// The signed-in account's role on the script's project.
  final CloudRole role;

  /// The position of the last change batch committed to its log.
  final int lastPosition;

  final DateTime updatedAt;
  final DateTime? deletedAt;

  /// The current version of the script's key; null before it has one.
  final int? keyVersion;

  /// The position the project owner last put their version in place of
  /// the cloud's at (see `CloudDocumentStore.putBaseline`); 0 when never.
  final int resetPosition;

  bool get isDeleted => deletedAt != null;
}

/// An account given a project, below its owner.
class CloudMember {
  const CloudMember({
    required this.userId,
    required this.role,
    this.certificate,
  });

  final String userId;
  final CloudRole role;

  /// The owner's certificate that this account was let in, up to which key
  /// version (see `Keyring.certifyMember`); null before the owner's device
  /// made one.
  final String? certificate;
}

/// Someone in a project, as its sharing screen lists them: the owner or a
/// member, by the name they picked or else their email.
class CloudPerson {
  const CloudPerson({
    required this.userId,
    required this.email,
    required this.role,
    required this.hasKey,
    this.name,
  });

  final String userId;
  final String email;
  final CloudRole role;

  /// The display name they picked, or null before they picked one.
  final String? name;

  /// What to call them: their name, else their email.
  String get label => (name?.isNotEmpty ?? false) ? name! : email;

  /// Whether they hold the project's current key. Until they do, the
  /// project's scripts stay closed to them.
  final bool hasKey;
}

/// The signed-in account's key as the cloud keeps it: the public half, and
/// the private half wrapped under the recovery code.
class CloudAccountKey {
  const CloudAccountKey({
    required this.publicKey,
    required this.wrappedKey,
    required this.recoveryConfirmed,
  });

  /// `X25519:<base64>`.
  final String publicKey;

  /// `RK1:…`, opened only with the recovery code.
  final String wrappedKey;

  /// Whether the user typed the recovery code back in.
  final bool recoveryConfirmed;
}

/// A device of the signed-in account asking for the account key.
class DeviceKeyRequest {
  const DeviceKeyRequest({
    required this.deviceId,
    required this.publicKey,
    required this.name,
    required this.requestedAt,
    this.commitment,
    this.approverNonce,
    this.deviceNonce,
    this.sealedKey,
  });

  final String deviceId;

  /// The key the device asked with, which the account key is sealed to.
  final String publicKey;

  final String name;
  final DateTime requestedAt;

  /// The hash of [publicKey] and [deviceNonce] the device asked with,
  /// before it revealed that value (see `ApprovalCode`).
  final String? commitment;

  /// The value the approving device added to the code.
  final String? approverNonce;

  /// The value the device committed to, revealed for [approverNonce].
  final String? deviceNonce;

  /// The account key sealed to [publicKey], once another device approved.
  final String? sealedKey;

  bool get isAnswered => sealedKey != null;

  DeviceKeyRequest copyWith({
    String? approverNonce,
    String? deviceNonce,
    bool clearDeviceNonce = false,
    String? sealedKey,
  }) => DeviceKeyRequest(
    deviceId: deviceId,
    publicKey: publicKey,
    name: name,
    requestedAt: requestedAt,
    commitment: commitment,
    approverNonce: approverNonce ?? this.approverNonce,
    deviceNonce: clearDeviceNonce ? null : deviceNonce ?? this.deviceNonce,
    sealedKey: sealedKey ?? this.sealedKey,
  );
}

/// What kind of device a device is, which is what it is called in the
/// account's list of devices.
enum DevicePlatform {
  iphone('iPhone'),
  ipad('iPad'),
  android('Android device'),
  windows('Windows device'),
  mac('Mac'),
  linux('Linux device');

  const DevicePlatform(this.label);

  final String label;

  static DevicePlatform? parse(String name) =>
      values.where((p) => p.name == name).firstOrNull;

  /// The name of the [number]th device of this kind: an Android, Windows or
  /// Linux device always has its number ("Windows device 2"), an iPhone,
  /// iPad or Mac only from the second on ("iPhone (2)"), as a number after
  /// their names reads as a model.
  String nameOf(int number) => switch (this) {
    iphone || ipad || mac => number == 1 ? label : '$label ($number)',
    android || windows || linux => '$label $number',
  };
}

/// One of the signed-in account's devices, as it registered itself.
class CloudDevice {
  const CloudDevice({
    required this.deviceId,
    required this.platform,
    required this.number,
    required this.addedAt,
    required this.lastSeenAt,
    this.publicKey,
    this.certificate,
    this.sealedAccountKey,
  });

  final String deviceId;
  final DevicePlatform platform;

  /// Its number among the account's devices of [platform], from 1.
  final int number;

  final DateTime addedAt;
  final DateTime lastSeenAt;

  /// The device's own key, once it was unlocked, and that key certified
  /// with the account key.
  final String? publicKey;
  final String? certificate;

  /// The account key sealed to [publicKey], after another device replaced
  /// it.
  final String? sealedAccountKey;

  String get name => platform.nameOf(number);
}

/// What registering a device answered.
class DeviceRegistration {
  const DeviceRegistration({required this.number, this.revived = false});

  /// The device's number among the account's devices of its platform.
  final int number;

  /// The device had been removed and was signed in again: it forgets its
  /// keys and asks to be approved.
  final bool revived;
}

/// What a problem report is about. [manual] and [crash] are sent by hand;
/// the rest the app notes on its own.
enum ProblemKind {
  /// Report a problem, written by the tester.
  manual('manual'),

  /// Sent after a session that did not shut down cleanly.
  crash('crash'),

  /// An error nothing caught: its type and stack.
  error('error'),

  /// A script put aside to wait for "Keep both versions".
  recovery('recovery'),

  /// Changes made here that were never sent, now sent.
  unsentResent('unsent_resent'),

  /// Changes made here that were never sent and can no longer be kept
  /// apart: the script waits for "Keep both versions".
  unsentFolded('unsent_folded'),

  /// A script's sync failing for a reason other than being offline.
  syncError('sync_error');

  const ProblemKind(this.wire);

  /// Its name in the cloud.
  final String wire;

  bool get byHand => this == manual || this == crash;
}

/// A problem report. It never carries script text: a script is named by
/// its id at most, and [detail] is a stack or a log the tester saw first.
class ProblemReport {
  const ProblemReport(this.kind, {this.scriptId, this.message, this.detail});

  final ProblemKind kind;
  final String? scriptId;

  /// What the tester wrote.
  final String? message;

  /// The log's end, or an error's type and stack.
  final String? detail;
}

/// The device a problem report comes from.
class ReportingDevice {
  const ReportingDevice({
    required this.deviceId,
    required this.platform,
    this.appVersion,
    this.os,
  });

  final String deviceId;
  final DevicePlatform platform;
  final String? appVersion;

  /// The operating system and its version, as the platform tells it.
  final String? os;
}

/// One line of a detailed sync log: when the device logged it, the script
/// it is about if any, and what happened, in ids and numbers only.
class SyncLogLine {
  const SyncLogLine({required this.at, required this.line, this.scriptId});

  /// The most lines one call files.
  static const maxPerCall = 500;

  /// The longest line the cloud keeps; longer ones are cut.
  static const maxLength = 1000;

  final DateTime at;
  final String line;
  final String? scriptId;

  Map<String, Object?> toJson() => {
    'at': at.toUtc().toIso8601String(),
    'script': scriptId,
    'line': line.length > maxLength ? line.substring(0, maxLength) : line,
  };
}

/// A device kept when the account key is replaced: the new key sealed to
/// the device's own key, and that key certified with the new one.
typedef KeptDevice = ({String sealedKey, String certificate});

/// One member's sealed copy of a version of a project's key.
class CloudProjectKey {
  const CloudProjectKey({
    required this.version,
    required this.userId,
    required this.sealedKey,
    this.rekey = false,
  });

  final int version;
  final String userId;
  final String sealedKey;

  /// The copy is of an account key since replaced: the owner makes the
  /// project a new key.
  final bool rekey;
}

/// A version of a script's key, wrapped under a version of a project's key.
class CloudScriptKey {
  const CloudScriptKey({
    required this.version,
    required this.projectId,
    required this.projectKeyVersion,
    required this.wrappedKey,
  });

  final int version;
  final String projectId;
  final int projectKeyVersion;
  final String wrappedKey;
}

/// What an account has seen of a script, as a device last read it: the
/// app's record, and the version to write the next one over.
class CloudSeen {
  const CloudSeen(this.record, this.version);

  final Uint8List record;
  final int version;
}

/// Which account and device a CRDT peer of a script belongs to.
class CloudPeer {
  const CloudPeer({
    required this.peerId,
    required this.userId,
    required this.deviceId,
    this.personPeerId,
  });

  final String peerId;
  final String userId;
  final String deviceId;

  /// For an assistant's peer, the peer of the person whose assistant it is.
  final String? personPeerId;

  bool get isAssistant => personPeerId != null;
}

/// One uploaded batch of CRDT changes, as committed to a script's log.
class CommittedBatch {
  const CommittedBatch({
    required this.position,
    required this.batchId,
    required this.peerId,
    required this.framingVersion,
    required this.changeVersion,
    required this.payload,
    this.byViewer = false,
  });

  /// Its place in the log. Positions commit in order, so a device that has
  /// applied position n has seen every batch below it.
  final int position;

  /// Chosen by the uploading device; committing it again is a no-op.
  final String batchId;
  final String peerId;

  /// The `ChangeCodec` framing and `Change` schema versions it was written
  /// with.
  final int framingVersion;
  final int changeVersion;

  final Uint8List payload;

  /// Whether a viewer of the project committed it. The cloud cannot read a
  /// batch, so it takes a viewer's like an editor's and marks it; a device
  /// applies only the comments in it (see `isCommentHandler`).
  final bool byViewer;
}

/// A script's snapshot baseline: its whole state up to a log position, as
/// an immutable object in the cloud.
class CloudBaseline {
  const CloudBaseline({
    required this.snapshotId,
    required this.coversPosition,
    required this.snapshotVersion,
    required this.byteSize,
    required this.sha256,
    this.versionVector,
    this.resetPosition = 0,
  });

  final String snapshotId;

  /// The last log position the snapshot includes: a device starting from it
  /// pulls the batches after this one.
  final int coversPosition;

  /// The `Snapshot` wrapper schema it was written with.
  final int snapshotVersion;
  final int byteSize;
  final String sha256;

  /// The bytes of the snapshot's `VersionVector`: what it holds, which a
  /// device that fell behind compares with what it has.
  final Uint8List? versionVector;

  /// The script's [CloudScript.resetPosition]: a device that has not
  /// started from a baseline at least that new starts from this one.
  final int resetPosition;
}

/// How far a device has applied a script's log, and when it was last there.
class CloudCheckpoint {
  const CloudCheckpoint({
    required this.deviceId,
    required this.userId,
    required this.position,
    required this.lastActiveAt,
    this.sceneId,
  });

  final String deviceId;
  final String userId;
  final int position;
  final DateTime lastActiveAt;
  final String? sceneId;
}

/// A device that had a script open lately, and where its writer was: what
/// the markers of who is where show.
class CloudActivity {
  const CloudActivity({
    required this.scriptId,
    required this.deviceId,
    required this.userId,
    required this.openAt,
    this.place,
    this.writerId,
    this.byOwner = false,
    this.editedAt,
    this.quick = false,
    this.away = false,
    this.asOf,
  });

  final String scriptId;
  final String deviceId;
  final String userId;

  /// When the device last said it had the script open.
  final DateTime openAt;

  /// When it last said it had edited the script, by the cloud's clock, or
  /// null if it never did.
  final DateTime? editedAt;

  /// Where its writer was then, as an encoded `TextAnchor`, or null.
  final String? place;

  /// The device's writer (its CRDT peer) in the script, when it registered
  /// one: viewers write nothing, so they have none.
  final String? writerId;

  /// Whether the account owns the script's project.
  final bool byOwner;

  /// Whether the device reports every few seconds, as it does with someone
  /// else in the script: a few missed reports then mean it is gone.
  final bool quick;

  /// Whether it said it went to the background: it was last seen at
  /// [openAt].
  final bool away;

  /// The cloud's time when this was read, by which [openAt] and [editedAt]
  /// were stamped; null when the cloud does not say.
  final DateTime? asOf;
}

/// A relay asking to be paired with an app, or paired with it (see
/// `CloudRelay`).
class RelayPairing {
  const RelayPairing({
    required this.deviceId,
    required this.publicKey,
    required this.commitment,
    required this.name,
    required this.requestedAt,
    this.accountKey,
    this.approverNonce,
    this.deviceNonce,
    this.sealedKey,
  });

  final String deviceId;

  /// The relay's own key, which the relay key is sealed to.
  final String publicKey;

  /// The hash of [publicKey] and [deviceNonce] the relay asked with.
  final String commitment;

  final String name;
  final DateTime requestedAt;

  /// The app's account key as the approving device has it.
  final String? accountKey;

  /// The value the approving device added to the code.
  final String? approverNonce;

  /// The value the relay committed to, revealed for [approverNonce].
  final String? deviceNonce;

  /// The relay key sealed to [publicKey], once a device approved.
  final String? sealedKey;

  bool get isPaired => sealedKey != null;
}

/// One message on a relay channel: a part of a sealed request, its
/// events, or a cancel, between the app's device [from] and the relay [to]
/// (or back). A sealed body too large for one message travels in [parts]
/// pieces.
class RelayWire {
  const RelayWire({
    required this.kind,
    required this.from,
    required this.to,
    required this.requestId,
    required this.body,
    this.seq = 0,
    this.part = 0,
    this.parts = 1,
  });

  final RelayWireKind kind;
  final String from;
  final String to;
  final String requestId;

  /// The order of a reply's messages, from 0.
  final int seq;

  final int part;
  final int parts;

  /// A piece of the sealed body.
  final String body;
}

enum RelayWireKind { request, reply, cancel }

/// A relay on the channel, as its presence says: [info] is what it
/// announced, sealed.
class RelayPresent {
  const RelayPresent(this.deviceId, this.info);

  final String deviceId;
  final String info;
}

/// What goes over a script's live channel, from device
/// [deviceId].
sealed class LiveMessage {
  const LiveMessage(this.deviceId);

  final String deviceId;
}

/// The device committed [position] to the log. With [batch], what it
/// committed there, so the others need not pull it; without, they pull.
final class LivePushed extends LiveMessage {
  const LivePushed(super.deviceId, this.position, {this.batch, this.place});

  final int position;

  /// The batch at [position], as the device sent it. Only the cloud can say
  /// whether a viewer committed it, so [CommittedBatch.byViewer] is always
  /// false here.
  final CommittedBatch? batch;

  /// Where the device's writer is (an encoded `TextAnchor`), when it could
  /// say: while someone types, the caret comes with the text it follows
  /// rather than as messages of its own.
  final String? place;
}

/// The device's writer is at [place] (an encoded `TextAnchor`), or nowhere
/// it can say.
final class LivePlace extends LiveMessage {
  const LivePlace(super.deviceId, this.place);

  final String? place;
}

/// The device is leaving the channel. With [closed], it closed the script
/// (or opened another) and is no longer in it; without, it stays in the
/// script, and its leaving the channel says nothing about where it is.
final class LiveLeft extends LiveMessage {
  const LiveLeft(super.deviceId, {required this.closed});

  final bool closed;
}

/// The device is on the channel: it joined, or was on it when this one
/// joined. Only the channel says this; nobody sends it.
final class LiveHere extends LiveMessage {
  const LiveHere(super.deviceId);
}

/// The device opened or closed a script of the project, and wrote so to
/// its activity: who is where is read again. Sent on a project's channel
/// only.
final class LiveMoved extends LiveMessage {
  const LiveMoved(super.deviceId);
}

/// The device committed [position] to script [scriptId]'s log, so the
/// others in the project can fetch it now rather than at their next round.
/// Sent on a project's channel only, and says nothing of what was written:
/// the batch stays sealed in the log.
final class LiveChanged extends LiveMessage {
  const LiveChanged(super.deviceId, this.scriptId, this.position);

  final String scriptId;
  final int position;
}

/// The device dropped off the channel without saying it would: the app was
/// closed, went to the background or lost its connection. Only the channel
/// says this; nobody sends it.
final class LiveGone extends LiveMessage {
  const LiveGone(super.deviceId);
}

/// Why a cloud call failed. Callers tell retrying apart from giving up by
/// the subtype, never by the message.
/// How full the account's cloud space is, every app together.
class CloudStorageUse {
  const CloudStorageUse({
    required this.activeBytes,
    required this.activeQuota,
    required this.usedBytes,
    required this.quota,
    this._pictureLimit,
    this._textBytes,
    this.fileBytes = 0,
    this.extraUnits = 0,
    this.keptUntil,
  });

  /// The live change log, in the cloud's database: what syncs now.
  final int activeBytes;
  final int activeQuota;

  /// Everything the account keeps, the live log included.
  final int usedBytes;

  /// The account's space: its plan's, with any extra space bought.
  final int quota;

  /// Where pictures stop: past it new pictures stay on the device, while
  /// text keeps syncing until text alone fills [quota]. 90% of the space.
  int get pictureLimit => _pictureLimit ?? quota * 9 ~/ 10;
  final int? _pictureLimit;

  /// What the account's text takes (live logs, archives, snapshots), and
  /// what its pictures take; together they are [usedBytes].
  int get textBytes => _textBytes ?? usedBytes - fileBytes;
  final int? _textBytes;
  final int fileBytes;

  /// How many units of extra space (5 GB each) the account has bought.
  final int extraUnits;

  /// When an account whose plan ended loses its cloud copy, a year after
  /// the plan ended; null while a plan runs. Devices keep their copies.
  final DateTime? keptUntil;

  /// Whether the live log is nearly full, though the space as a whole has
  /// room: older logs go to the archive at night and free it.
  bool get activeNearlyFull => activeBytes >= activeQuota * 0.9;

  /// Whether the space is 80% used: the apps warn before pictures stop.
  bool get nearlyFull => quota > 0 && usedBytes >= quota * 0.8;

  /// Whether new pictures are refused: the space is 90% used.
  bool get picturesStopped => quota > 0 && usedBytes >= pictureLimit;

  /// Whether text is refused too: text alone fills the space. Nothing new
  /// syncs until something is deleted or space is added.
  bool get full => quota > 0 && textBytes >= quota;

  /// The share of the space used, from 0 to 1.
  double get fullness => [
    if (quota > 0) usedBytes / quota,
    0.0,
  ].reduce((a, b) => a > b ? a : b).clamp(0.0, 1.0);
}

/// How much space one of the account's scripts takes in the cloud, every
/// copy of it together (log, archives, snapshots, pictures), for a list of
/// what to delete to free space.
class CloudScriptSize {
  const CloudScriptSize({required this.scriptId, required this.bytes});

  final String scriptId;
  final int bytes;
}

sealed class CloudException implements Exception {
  const CloudException(this.message);

  final String message;

  @override
  String toString() => '$runtimeType: $message';
}

/// Not signed in, or the account has no (or too weak a) role. Includes a
/// grant that was revoked.
class CloudAccessDenied extends CloudException {
  const CloudAccessDenied(super.message);
}

/// The account's email address is not confirmed yet: the code the cloud
/// emailed to it confirms it.
class CloudUnconfirmed extends CloudAccessDenied {
  const CloudUnconfirmed(super.message);
}

/// The project or script was deleted. Its tombstone stays, so a device with
/// a copy keeps that copy local rather than uploading it again.
class CloudGone extends CloudException {
  const CloudGone(super.message);
}

/// No such account, project or script.
class CloudNotFound extends CloudException {
  const CloudNotFound(super.message);
}

/// The request itself was refused (a value out of range, say). Retrying it
/// unchanged fails again.
class CloudInvalid extends CloudException {
  const CloudInvalid(super.message);
}

/// Someone else changed what the call was built on (another device
/// registered a baseline first): read it again and retry.
class CloudConflict extends CloudException {
  const CloudConflict(super.message);
}

/// The batches asked for were folded into the baseline and deleted (the
/// device was away longer than the cloud keeps them): start again from the
/// current baseline.
class CloudCompacted extends CloudException {
  const CloudCompacted(super.message);
}

/// The cloud could not be reached or failed on its side: retry later.
class CloudUnavailable extends CloudException {
  const CloudUnavailable(super.message);
}

/// This account sent more in the last minute than the cloud takes: like
/// being offline, what waits goes in a later round.
class CloudBusy extends CloudUnavailable {
  const CloudBusy(super.message);
}

/// The project owner's cloud storage is full: the account's space, or the
/// part of it that can be live change log ([CloudStorageUse] tells which).
/// Nothing new is taken until compaction, the nightly archive or deleting
/// scripts makes room; edits wait on the device.
class CloudFull extends CloudException {
  const CloudFull(super.message);
}

/// The account has no active subscription to this app's sync, and the app's
/// sync is paid. Everything synced stays readable; nothing new is taken
/// until [CloudBilling] says the account may sync again.
class CloudUnpaid extends CloudAccessDenied {
  const CloudUnpaid(super.message);
}

/// The script, title or place is encrypted and this device
/// cannot open it: the account key is not unlocked here, or nobody has
/// given this account the project's key yet. Nothing was changed; it syncs
/// once the key is here.
class CloudLocked extends CloudException {
  const CloudLocked(super.message);
}

/// Where an account's subscription to an app's sync stands.
enum SubscriptionStatus {
  /// Paid for, until [SyncSubscription.activeUntil].
  active,

  /// It was cancelled or not renewed.
  ended,
}

/// A plan the account can buy. Each is a yearly subscription sold through
/// Polar; [key] is how the server names it.
enum SyncPlan {
  /// Sync and relay in every Anttila.dev app.
  sync('sync'),

  /// Everything in [sync], plus sharing Slugger scripts with co-writers.
  /// Only the owner of a shared script needs it.
  sluggerCollab('slugger_collab');

  const SyncPlan(this.key);

  final String key;

  /// The plan the server calls [key], or null for a key that is no plan
  /// (a subscription to one app, granted by hand).
  static SyncPlan? ofKey(String? key) =>
      values.where((plan) => plan.key == key).firstOrNull;
}

/// The app store a plan was bought in, by an app installed from it. A plan
/// bought there is managed and cancelled there, not on the seller's page.
enum PlanStore {
  googlePlay('google_play', 'Google Play'),
  appStore('app_store', 'App Store');

  const PlanStore(this.key, this.title);

  final String key;

  /// The store's name as people know it, the same in every language.
  final String title;

  /// The store the server calls [key], or null for a plan from the seller.
  static PlanStore? ofKey(String? key) =>
      values.where((store) => store.key == key).firstOrNull;
}

/// A purchase the store reported to the app, for the server to look up in
/// the store and keep for the account. [id] is Google Play's purchase token
/// or the App Store's transaction id. [appId] is the package or bundle id
/// the store sold it in.
class StorePurchase {
  const StorePurchase({
    required this.store,
    required this.appId,
    required this.id,
  });

  final PlanStore store;
  final String appId;
  final String id;

  @override
  bool operator ==(Object other) =>
      other is StorePurchase &&
      other.store == store &&
      other.appId == appId &&
      other.id == id;

  @override
  int get hashCode => Object.hash(store, appId, id);
}

/// What the server made of a [StorePurchase].
enum StorePurchaseResult {
  /// Kept for this account: its plan runs from now on.
  saved,

  /// Bought for another account, which still exists. The store account
  /// bought it while signed in to that one.
  taken,

  /// The store doesn't know the purchase, or it is of nothing the server
  /// sells.
  unknown,
}

/// A plan the account pays for in an app store. Deleting the account
/// doesn't end it: the store keeps charging until it is cancelled there.
class StorePlan {
  const StorePlan({
    required this.plan,
    required this.store,
    required this.appId,
    required this.productId,
    this.activeUntil,
    this.autoRenews = true,
    this.trial = false,
  });

  final SyncPlan plan;
  final PlanStore store;

  /// The app it was bought in, whose store page manages it.
  final String appId;
  final String productId;
  final DateTime? activeUntil;

  /// False once cancelled: it runs to [activeUntil] and ends.
  final bool autoRenews;
  final bool trial;

  @override
  bool operator ==(Object other) =>
      other is StorePlan &&
      other.plan == plan &&
      other.store == store &&
      other.appId == appId &&
      other.productId == productId &&
      other.activeUntil == activeUntil &&
      other.autoRenews == autoRenews &&
      other.trial == trial;

  @override
  int get hashCode => Object.hash(
    plan,
    store,
    appId,
    productId,
    activeUntil,
    autoRenews,
    trial,
  );
}

/// The account's sync for one app: whether the app charges for it, whether
/// this account may sync, and its subscription if it has had one. In an app
/// with sharing, also whether sharing is paid and whether this account may
/// share.
class SyncSubscription {
  const SyncSubscription({
    required this.required,
    required this.allowed,
    this.status,
    this.activeUntil,
    this.granted = false,
    this.plan,
    this.trial = false,
    this.collabRequired = false,
    this.collab = true,
    this.store,
  });

  /// An app whose sync is free, or a cloud that sells nothing.
  static const free = SyncSubscription(required: false, allowed: true);

  /// Whether the app's sync needs a subscription. Until it does, everyone
  /// syncs.
  final bool required;

  /// Whether this account may sync the app now. A few days past
  /// [activeUntil] still count, for a renewal reported late.
  final bool allowed;

  /// Null when the account never subscribed.
  final SubscriptionStatus? status;

  /// When the paid period ends, or the trial. Null for one [granted] by
  /// hand, which doesn't end.
  final DateTime? activeUntil;

  /// Given rather than bought: there is nothing to manage.
  final bool granted;

  /// The plan the subscription is to. Null when there is none, or for a
  /// subscription to this one app.
  final SyncPlan? plan;

  /// Running on a free trial: the first payment is at [activeUntil].
  final bool trial;

  /// Whether sharing this app's projects needs a plan that includes it.
  final bool collabRequired;

  /// Whether this account may share its projects now. A co-writer never
  /// needs it: the owner's plan covers everyone in a shared project.
  final bool collab;

  /// The app store the plan was bought in, where it is managed; null for
  /// one from the seller or [granted].
  final PlanStore? store;

  @override
  bool operator ==(Object other) =>
      other is SyncSubscription &&
      other.required == required &&
      other.allowed == allowed &&
      other.status == status &&
      other.activeUntil == activeUntil &&
      other.granted == granted &&
      other.plan == plan &&
      other.trial == trial &&
      other.collabRequired == collabRequired &&
      other.collab == collab &&
      other.store == store;

  @override
  int get hashCode => Object.hash(
    required,
    allowed,
    status,
    activeUntil,
    granted,
    plan,
    trial,
    collabRequired,
    collab,
    store,
  );
}

/// A plan the account pays for through the seller, which deleting the
/// account ends.
class PaidPlan {
  const PaidPlan({required this.plan, this.activeUntil, this.trial = false});

  final SyncPlan plan;

  /// When the paid period, or the trial, ends.
  final DateTime? activeUntil;
  final bool trial;

  @override
  bool operator ==(Object other) =>
      other is PaidPlan &&
      other.plan == plan &&
      other.activeUntil == activeUntil &&
      other.trial == trial;

  @override
  int get hashCode => Object.hash(plan, activeUntil, trial);
}
