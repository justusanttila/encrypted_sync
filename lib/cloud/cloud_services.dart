import 'dart:typed_data';

import 'cloud_types.dart';

// The cloud as the app sees it: accounts, the directory of projects and
// scripts with who may use them, and the durable change log. Supabase is one
// implementation (see supabase_cloud.dart); the editor, the CRDT and the
// local repository depend on these interfaces only, so another host can
// replace it. Every method throws a [CloudException] subtype on failure.

/// Signing in and out. Local editing never waits on it.
abstract interface class CloudAuth {
  /// The signed-in account, or null.
  CloudAccount? get account;

  /// Emits the account whenever it changes (null when signed out).
  Stream<CloudAccount?> get accountChanges;

  /// Creates an account and signs in. Throws [CloudUnconfirmed] when the
  /// cloud first wants the address confirmed: it has emailed a code for
  /// [confirmEmail].
  Future<CloudAccount> signUp({
    required String email,
    required String password,
  });

  /// Throws [CloudUnconfirmed] for an account whose address was never
  /// confirmed; [resendConfirmation] sends a fresh code.
  Future<CloudAccount> signIn({
    required String email,
    required String password,
  });

  /// Confirms a new account's address with the code emailed to it, and
  /// signs in.
  Future<CloudAccount> confirmEmail({
    required String email,
    required String code,
  });

  /// Emails a new code to confirm the address with.
  Future<void> resendConfirmation(String email);

  /// Emails a code that lets [resetPassword] set a new password.
  Future<void> sendPasswordReset(String email);

  /// Sets a new password with the code [sendPasswordReset] emailed, and
  /// signs in.
  Future<CloudAccount> resetPassword({
    required String email,
    required String code,
    required String password,
  });

  Future<void> signOut();

  /// Deletes the signed-in account for good, with the projects it owns
  /// (for everyone they were shared with), and signs out.
  Future<void> deleteAccount();
}

/// Projects and scripts in the cloud, and who may use them. The project is
/// the unit of sync and sharing: its scripts go wherever it goes. These metadata
/// operations are not part of the screenplay CRDT: the last rename or move
/// the cloud commits wins, and a delete leaves a tombstone.
abstract interface class CloudDirectory {
  /// Every project the account can see, deleted ones included.
  Future<List<CloudProject>> projects();

  /// Every script in the account's projects, deleted ones included: what a
  /// second device lists to find the account's work.
  Future<List<CloudScript>> scripts();

  /// Brings a local project into the cloud under this account. Calling it
  /// again for a project this account already claimed does nothing.
  Future<void> claimProject(String id, String title);

  /// Adds a local script to a cloud project, under its local id. Editors
  /// and owners; adding it again does nothing.
  ///
  /// A [production] plan (Slugger) is marked as one, which lets the
  /// project's producers write it; producers may add one too.
  Future<void> addScript(
    String id,
    String projectId,
    String title, {
    bool production = false,
  });

  Future<void> renameProject(String id, String title);

  Future<void> renameScript(String id, String title);

  /// Moves a script to another project the account edits.
  Future<void> moveScript(String id, String projectId);

  Future<void> deleteProject(String id);

  Future<void> deleteScript(String id);

  /// Brings a deleted script back, for a device that went on with it after
  /// the deletion and sends it again. A log the server already dropped
  /// starts again empty past its last position. Editors and owners.
  Future<void> restoreScript(String id);

  /// Shares a project with the account at [email]; returns that account's
  /// id. Sharing again changes the role.
  Future<String> shareProject(String id, String email, CloudRole role);

  /// Takes back [userId]'s grant (or leaves, for this account's own).
  Future<void> revokeProject(String id, String userId);

  /// The accounts a project was shared with.
  Future<List<CloudMember>> projectMembers(String id);

  /// Everyone in a project, the owner first, by email. Anyone in it may
  /// ask; anyone else gets [CloudAccessDenied].
  Future<List<CloudPerson>> projectPeople(String id);

  /// Whether this account is still in project [id], deleted or not. Asked
  /// only of a project missing from [projects], which may just be one whose
  /// title this device can't read yet.
  Future<bool> hasProject(String id);

  /// The name this account goes by with the people it shares with, or null
  /// before it picked one.
  Future<String?> displayName();

  /// Names this account [name]; an empty one takes the name away. Not
  /// unique, and nothing signs in with it.
  Future<void> setDisplayName(String name);
}

/// Where the encryption keys travel. The cloud keeps them only
/// as blobs it cannot open; `lib/crypto/keyring.dart` makes and opens them.
/// A [CloudConflict] means another device got there first: read again.
abstract interface class CloudKeyStore {
  /// The signed-in account's key, or null before its first device made one.
  Future<CloudAccountKey?> accountKey();

  /// Stores the account key made on this device, or (with the same public
  /// key) a new recovery wrap. [CloudConflict] when the account has another
  /// key already.
  Future<void> putAccountKey(String publicKey, String wrappedKey);

  /// The user typed the recovery code back in.
  Future<void> confirmRecovery();

  /// The public key of an account sharing a project with this one, or null
  /// while it has none.
  Future<String?> publicKeyOf(String userId);

  /// Project [projectId]'s owner and their public key, or null while they
  /// have none: the one key, besides the account's own, that its copies of
  /// the project's keys are taken from.
  Future<({String userId, String publicKey})?> projectOwnerKey(
    String projectId,
  );

  /// The owner certifies members of a project, by user id to certificate
  /// (see `Keyring.certifyMember`). Members no longer in the project are
  /// left out.
  Future<void> certifyMembers(
    String projectId,
    Map<String, String> certificates,
  );

  /// This device asks the account's other devices for the account key,
  /// committed to a value it reveals later (see `ApprovalCode`). Asking
  /// again with another key or commitment starts the request over.
  Future<void> requestDeviceKey(
    String deviceId,
    String publicKey, {
    required String commitment,
    String name = '',
  });

  /// Another device starts comparing codes with [deviceId]'s request for
  /// [publicKey], adding [nonce]; offering again takes back a value the
  /// device revealed. [CloudConflict] if the request changed or was
  /// answered.
  Future<void> offerDeviceNonce(
    String deviceId,
    String publicKey,
    String nonce,
  );

  /// The asking device reveals [nonce] for the [approverNonce] it saw.
  /// [CloudConflict] if another value was offered meanwhile.
  Future<void> revealDeviceNonce(
    String deviceId,
    String publicKey,
    String approverNonce,
    String nonce,
  );

  /// The account's devices asking for its key, answered or not.
  Future<List<DeviceKeyRequest>> deviceKeyRequests();

  /// Answers [deviceId]'s request with the account key sealed to
  /// [publicKey], the key the user approved. [CloudConflict] if the request
  /// changed meanwhile.
  Future<void> answerDeviceKey(
    String deviceId,
    String publicKey,
    String sealedKey,
  );

  /// Removes [deviceId]'s request: declined, or taken.
  Future<void> clearDeviceKey(String deviceId);

  /// Registers this device in the account's list, or notes that it was
  /// seen, with its own key and certificate once it has them, and the
  /// version of the app it runs. [CloudGone]
  /// when another device removed it.
  Future<DeviceRegistration> registerDevice(
    String deviceId,
    DevicePlatform platform, {
    String? publicKey,
    String? certificate,
    String? appVersion,
  });

  /// The account's devices, but those removed.
  Future<List<CloudDevice>> devices();

  /// Removes another of the account's devices: its sign-in ends.
  Future<void> removeDevice(String deviceId);

  /// Swaps the account key for [publicKey] (see `Keyring.replaceAccountKey`):
  /// [wrappedKey] under a new recovery code, [projectKeys] every copy of a
  /// project key sealed to the account sealed again, by (project id,
  /// version), and [devices] the devices kept, by id. [CloudConflict] when
  /// a copy is missing from [projectKeys].
  Future<void> replaceAccountKey({
    required String publicKey,
    required String wrappedKey,
    required Map<(String, int), String> projectKeys,
    required Map<String, KeptDevice> devices,
  });

  /// The copies of a project's keys this account may read: its own, or
  /// every member's for the owner.
  Future<List<CloudProjectKey>> projectKeys(String projectId);

  /// Stores copies of version [version] of a project's key, by user id.
  /// With [isNew], the owner starts that version. A copy already stored is
  /// kept, unless the owner sends it: theirs replaces it.
  Future<void> putProjectKeys(
    String projectId,
    int version,
    Map<String, String> sealedKeys, {
    required bool isNew,
  });

  /// Every wrap of a script's keys.
  Future<List<CloudScriptKey>> scriptKeys(String scriptId);

  /// Every wrap of the keys of each of [scriptIds] this account may read,
  /// by script id, in one request: a device that just opened reads the
  /// keys of all its titles at once rather than one script at a time. A
  /// script left out has none it may read.
  Future<Map<String, List<CloudScriptKey>>> scriptKeysOf(
    Iterable<String> scriptIds,
  );

  /// Stores version [version] of a script's key wrapped under version
  /// [projectKeyVersion] of its project's key. With [isNew], that version
  /// starts.
  Future<void> putScriptKey(
    String scriptId,
    int version,
    int projectKeyVersion,
    String wrappedKey, {
    required bool isNew,
  });
}

/// Files kept beside a script's log, such as a book's pictures: each is
/// stored once under a name the app chooses and never changes after, so the
/// devices that need it download it by that name.
abstract interface class CloudFileStore {
  /// Keeps [bytes] as [name] among [scriptId]'s files. A name already there
  /// stays as it is, so an upload retried after a lost reply is no error.
  Future<void> putFile(String scriptId, String name, Uint8List bytes);

  /// The file [name] of [scriptId], or null when there is none.
  Future<Uint8List?> getFile(String scriptId, String name);

  /// Removes the file; one already gone is no error.
  Future<void> removeFile(String scriptId, String name);

  /// The names of [scriptId]'s files in [folder] (a name's part before its
  /// last `/`), each without the folder, in no particular order: for files
  /// no list in the script's log names, such as copies of it kept by date.
  Future<List<String>> listFiles(String scriptId, String folder);
}

/// Files of one account's own in a project, which nobody else in the
/// project reaches: a writer's chats with the assistant, say. The account
/// is the signed-in one; each file is kept under a name the app chooses,
/// and written over when it changes.
abstract interface class CloudPersonalStore {
  /// Keeps [bytes] as [name] among the account's files in [projectId],
  /// over what was there. [CloudFull] when the account's space has no room.
  Future<void> putPersonal(String projectId, String name, Uint8List bytes);

  /// The account's file [name] in [projectId], or null when there is none.
  Future<Uint8List?> getPersonal(String projectId, String name);

  /// Removes it; one already gone is no error.
  Future<void> removePersonal(String projectId, String name);

  /// The names of the account's files in [folder] of [projectId], each
  /// without the folder.
  Future<List<String>> listPersonal(String projectId, String folder);
}

/// What this account has seen of each script, kept for it alone: one
/// record a script, which its devices write in turn, each over the version
/// it last read, so none loses what another added.
abstract interface class CloudSeenStore {
  /// This account's record of [scriptId], or null when there is none.
  Future<CloudSeen?> seenRecord(String scriptId);

  /// Writes [record] over version [over] (0 when there was none) and
  /// returns the new version; null when another device wrote first, to be
  /// read, merged with and written again.
  Future<int?> putSeen(String scriptId, Uint8List record, {required int over});
}

/// A script's durable log of CRDT change batches, its snapshot baselines,
/// the peers that write it, and each device's checkpoint.
abstract interface class CloudDocumentStore {
  /// Records that CRDT peer [peerId] on script [scriptId] is this account's
  /// device [deviceId], or, with [personPeerId], that device's assistant.
  Future<void> registerPeer(
    String scriptId, {
    required String peerId,
    required String deviceId,
    String? personPeerId,
  });

  /// Every registered peer of a script, to resolve authors to accounts.
  Future<List<CloudPeer>> peers(String scriptId);

  /// Commits one batch and returns its position in the log. The same
  /// [batchId] again returns the position it already has.
  Future<int> commitBatch(
    String scriptId, {
    required String batchId,
    required String peerId,
    required int framingVersion,
    required int changeVersion,
    required int changeCount,
    required Uint8List payload,
  });

  /// The batches committed after position [after], oldest first, at most
  /// [limit] of them, read from an archive when the cloud moved them out of
  /// its database. Throws [CloudCompacted] when some of them are
  /// gone.
  Future<List<CommittedBatch>> batchesAfter(
    String scriptId,
    int after, {
    int limit = 200,
  });

  /// Records how far device [deviceId] has applied the log. Never moves a
  /// checkpoint back.
  Future<void> setCheckpoint(
    String scriptId, {
    required String deviceId,
    required int position,
    String? sceneId,
  });

  Future<List<CloudCheckpoint>> checkpoints(String scriptId);

  /// Records that device [deviceId] has script [scriptId] open now, with its
  /// writer at [place] (an encoded `TextAnchor`), with [edited] that it
  /// sent edits to the script since its last report, and with [quick] that
  /// it reports every few seconds. Not a checkpoint: pulling a script is
  /// not being in it.
  Future<void> reportActivity(
    String scriptId, {
    required String deviceId,
    String? place,
    bool edited = false,
    bool quick = false,
  });

  /// Records that device [deviceId] left script [scriptId]: with [closed]
  /// it closed the script and is no longer shown in it; without, it went to
  /// the background and shows as last seen, until it reports again.
  Future<void> leaveActivity(
    String scriptId, {
    required String deviceId,
    bool closed = true,
  });

  /// The devices that had any of the account's scripts open in the last
  /// [within], this account's own included, most recent first.
  Future<List<CloudActivity>> recentActivity({
    Duration within = const Duration(minutes: 30),
  });

  /// The script's current baseline, or null before it has one.
  Future<CloudBaseline?> currentBaseline(String scriptId);

  /// Uploads [snapshot] (the bytes of a `Snapshot`) as [snapshotId] and
  /// registers it as the baseline covering the log up to [coversPosition].
  /// [expected] is the baseline it was built on; when another device
  /// registered a newer one meanwhile, this throws [CloudConflict].
  ///
  /// With [reset], only the project owner's: the owner's version takes the
  /// place of the cloud's whatever baseline is current, and every device
  /// starts again from it (see [CloudScript.resetPosition]). [expected] is
  /// not looked at then.
  Future<void> putBaseline(
    String scriptId, {
    required String snapshotId,
    required Uint8List snapshot,
    required Uint8List versionVector,
    required int snapshotVersion,
    required int coversPosition,
    String? expected,
    bool reset = false,
  });

  /// The bytes of a baseline's snapshot, checked against its digest.
  Future<Uint8List> downloadBaseline(String scriptId, CloudBaseline baseline);

  /// Once baseline [verified] is registered and read back: deletes the
  /// batches the baseline before it covers (beyond the cloud's retention
  /// window) and returns the ids of baselines no longer kept, for
  /// [removeBaseline]. With [idle], for a script nobody wrote in within
  /// that window, it deletes what [verified] itself covers. Does nothing
  /// when [verified] is no longer current.
  Future<List<String>> retireHistory(
    String scriptId,
    String verified, {
    bool idle = false,
  });

  /// Deletes retired baseline [snapshotId]'s object, then its record.
  Future<void> removeBaseline(String scriptId, String snapshotId);

  /// Deletes this account's upload [snapshotId] that never became a
  /// baseline (another device registered first).
  Future<void> discardUpload(String scriptId, String snapshotId);
}

/// Live sync: a channel per script that devices join by
/// themselves while the script is open, so each hears at once when another
/// is in it. It passes on what each commits, says "pull now" and where
/// carets are; the log stays the only record, so a channel that fails or
/// never opens costs speed and nothing else.
abstract interface class LiveCollaborationTransport {
  /// Joins script [scriptId]'s channel as device [deviceId]. A
  /// [CloudException] when it is refused (no access, over a limit) or
  /// cannot be reached.
  Future<LiveChannel> join(String scriptId, {required String deviceId});

  /// Joins project [projectId]'s channel as device [deviceId]: each device
  /// with one of its scripts open is on it, and says there when it opens or
  /// closes one ([LiveMoved]), so the others know at once which script it
  /// is in, and tells when it committed to one of them ([LiveChanged]).
  /// Fails as [join] does.
  Future<LiveChannel> joinProject(String projectId, {required String deviceId});
}

/// The relay (see anttila_supabase's
/// `supabase/migrations/20261024150000_relay.sql`):
/// a device of the account that runs the AI requests of its other devices
/// against a local model. Each app pairs it on its own by comparing codes
/// as for a new device, and gives it a relay key that opens nothing else.
/// Requests and replies go sealed over a channel per app and account.
abstract interface class CloudRelay {
  /// Registers the relay in the account's list of devices, or notes that
  /// it was seen. [CloudGone] when another device removed it.
  Future<DeviceRegistration> registerRelay(
    String deviceId,
    DevicePlatform platform, {
    String? appVersion,
  });

  /// The relay asks to be paired with [app], committed to a value it
  /// reveals later. Asking again with another key or commitment starts
  /// over.
  Future<void> requestRelayKey(
    String app,
    String deviceId,
    String publicKey, {
    required String commitment,
    String name = '',
  });

  /// An app's device starts comparing codes with the relay, adding [nonce]
  /// and the app's [accountKey]. [CloudConflict] if the request changed or
  /// was answered.
  Future<void> offerRelayNonce(
    String app,
    String deviceId,
    String publicKey,
    String nonce,
    String accountKey,
  );

  /// The relay reveals [nonce] for the [approverNonce] it saw.
  /// [CloudConflict] if another value was offered meanwhile.
  Future<void> revealRelayNonce(
    String app,
    String deviceId,
    String publicKey,
    String approverNonce,
    String nonce,
  );

  /// The account's relays for [app], paired or asking.
  Future<List<RelayPairing>> relayPairings(String app);

  /// Answers the relay with the relay key sealed to [publicKey].
  /// [CloudConflict] if the request changed meanwhile.
  Future<void> answerRelayKey(
    String app,
    String deviceId,
    String publicKey,
    String sealedKey,
  );

  /// Declines or unpairs the relay [deviceId] for [app].
  Future<void> clearRelayKey(String app, String deviceId);

  /// Joins [app]'s relay channel as [deviceId]. A [CloudException] when it
  /// is refused or cannot be reached.
  Future<RelayChannel> joinRelay(String app, {required String deviceId});
}

/// One joined relay channel. Its messages are sealed by the caller; the
/// channel only carries them.
abstract interface class RelayChannel {
  /// The messages sent to this device. Ends with an error when the
  /// channel fails, and ends after [leave].
  Stream<RelayWire> get messages;

  /// The relays on the channel now.
  List<RelayPresent> get present;

  /// [present], each time it changes.
  Stream<List<RelayPresent>> get relays;

  /// Sends [wire]. Best effort: lost on a failed channel.
  Future<void> send(RelayWire wire);

  /// Shows this device on the channel as a relay, with [info], sealed.
  /// Announcing again replaces it.
  Future<void> announce(String info);

  Future<void> leave();
}

/// Paying for sync and sharing: the account's plan ([SyncPlan]), a yearly
/// subscription sold through Polar by anttila_supabase's `billing`
/// function, or, in an app installed from Google Play or the App Store, by
/// the store. The plan is the account's, so every device signed in to it,
/// in every app, syncs.
abstract interface class CloudBilling {
  /// The account's sync of [app] as the cloud sees it now.
  Future<SyncSubscription> syncSubscription(String app);

  /// A checkout page for the Sync plan, for this account, to open in the
  /// browser. [returnUrl] is where it goes once paid.
  @Deprecated('Use checkoutPlan')
  Future<Uri> checkout(String app, {Uri? returnUrl});

  /// A checkout page for [plan], for this account, to open in the browser;
  /// [returnUrl] is where it goes once paid. Null when there is nothing to
  /// pay there: an account on the other plan has it changed at once (the
  /// difference is charged or credited to its card), and one already on
  /// [plan] keeps it. Refresh the subscription after either.
  Future<Uri?> checkoutPlan(SyncPlan plan, {Uri? returnUrl});

  /// Sets the account's extra space to [units] of 5 GB each, sold beside a
  /// plan that syncs and only counting while one runs. A checkout page to
  /// open in the browser when the account has none yet; null when the
  /// running extra space was changed at once (the difference is charged or
  /// credited to its card), or ends at its period's end for 0. Refresh the
  /// subscription after either.
  Future<Uri?> buySpace(int units, {Uri? returnUrl});

  /// The plans the account pays for, which deleting the account ends.
  Future<List<PaidPlan>> paidPlans();

  /// The page where the account cancels its subscription or finds its
  /// invoices, or null when it never bought one.
  Future<Uri?> subscriptionPortal({Uri? returnUrl});

  /// Asks the seller for the account's subscription now, for when it was
  /// just paid and the seller's own notice hasn't arrived.
  Future<void> refreshSubscription();

  /// Has the server look [purchase] up in its store and keep it for this
  /// account. Sent after every purchase and restore; the app finishes the
  /// purchase in the store only once it is [StorePurchaseResult.saved].
  Future<StorePurchaseResult> saveStorePurchase(StorePurchase purchase);

  /// The plans the account pays for in an app store, which deleting the
  /// account doesn't end.
  Future<List<StorePlan>> storePlans();
}

/// The account's cloud space: one pool for every app, of which part can be
/// live change log, the rest archived logs, snapshots and files. Nothing
/// here reads content.
abstract interface class CloudStorageSpace {
  /// How much of the account's space is used, every app's together.
  Future<CloudStorageUse> storageUse();

  /// The account's own scripts in this app that take the most space,
  /// largest first, for choosing what to delete. Deleted scripts are left
  /// out: they no longer count.
  Future<List<CloudScriptSize>> largestScripts({int limit = 20});

  /// Asks for script [scriptId]'s log to be archived at the cloud's next
  /// nightly run, for one no device of the account keeps. Its batches stay
  /// readable ([CloudDocumentStore.batchesAfter] reads archives), and
  /// writing to it again makes it live as before. Editors and owners.
  Future<void> requestArchive(String scriptId);
}

/// Which builds of the app may still sync, so a release that older builds
/// can't sync with safely can turn them off without a release of its own.
abstract interface class CloudAppVersions {
  /// The oldest build of the app that may sync, by the build number after
  /// the "+" in its version; 0 while any may. A build below it stops
  /// syncing and asks for an update. Needs no account.
  Future<int> minimumBuild();
}

/// Whether an account was deleted, for a device that lost the account's
/// session and keeps its data apart from other accounts': a deletion can
/// mean the data has nowhere left to sync, where a sign-out or a removed
/// device does not.
abstract interface class CloudDeletedAccounts {
  /// Whether account [accountId] was deleted, from any device or app.
  /// Needs no account. [CloudUnavailable] offline.
  Future<bool> accountDeleted(String accountId);
}

/// Problem reports from testers' devices, read in the cloud's dashboard
/// and never by the app.
abstract interface class CloudProblemReports {
  /// Files [report] from [device]. [CloudBusy] when the device sent too
  /// many this hour.
  Future<void> sendProblemReport(ReportingDevice device, ProblemReport report);
}

/// An app's detailed sync log: what a device's sync did, sent only after
/// its user turned the log on and accepted its terms, for the developer to
/// read in the cloud. Never read by the app.
abstract interface class CloudSyncLogs {
  /// Files [lines] (at most [SyncLogLine.maxPerCall]) from [device], whose
  /// user accepted version [termsVersion] of the log's terms. [CloudBusy]
  /// when the device sent too many this hour.
  Future<void> sendSyncLog(
    ReportingDevice device, {
    required int termsVersion,
    required List<SyncLogLine> lines,
  });
}

/// One joined live channel.
abstract interface class LiveChannel {
  /// What the other devices send; never this device's own. Ends with an
  /// error when the channel fails, and ends after [leave].
  Stream<LiveMessage> get messages;

  /// Sends [message] to the others. Best effort: lost on a failed channel.
  Future<void> send(LiveMessage message);

  Future<void> leave();
}
