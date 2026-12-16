import 'dart:async';
import 'dart:typed_data';

import 'package:encrypted_sync/cloud/cloud_services.dart';
import 'package:encrypted_sync/cloud/cloud_types.dart';

/// A script as the fake cloud holds it.
class FakeScript {
  FakeScript(this.id, this.projectId, this.title);

  final String id;
  String projectId;
  String title;
  bool deleted = false;

  /// Whether it is a production plan, which producers write.
  bool production = false;

  /// When it was deleted, as the cloud's clock had it.
  DateTime? deletedAt;
  final batches = <CommittedBatch>[];
  var lastPosition = 0;

  /// When the script was last written to or changed, as the cloud's clock
  /// had it.
  DateTime updatedAt = DateTime(2026);

  /// Every batch at or before this position was deleted.
  var prunedThrough = 0;

  /// When the account asked for the log to be archived
  /// ([CloudStorageSpace.requestArchive]).
  DateTime? archiveRequestedAt;

  /// Where the project owner last put their version in place of the
  /// cloud's.
  var resetPosition = 0;

  /// Uploaded snapshot objects by id.
  final baselines = <String, Uint8List>{};
  CloudBaseline? baseline;
  CloudBaseline? previous;

  /// Baselines no longer kept, whose objects wait to be removed.
  final retired = <String>[];
  final peers = <String, CloudPeer>{};
  final checkpoints = <String, CloudCheckpoint>{};

  /// Where each device last said it was, by device id.
  final activity = <String, CloudActivity>{};

  /// The devices whose activity says they closed the script.
  final closed = <String>{};
}

/// One in-memory cloud shared by every [FakeCloud] client, with switches
/// for the failures sync has to survive. Access is simplified: every
/// account may use every project, unless [revoked].
class FakeServer {
  final projects = <String, ({String title, bool deleted})>{};
  final scripts = <String, FakeScript>{};

  /// Drops the logs of deleted scripts, as the server does a week after
  /// the deletion.
  void purgeDeleted() {
    for (final script in scripts.values) {
      if (script.deleted) script.batches.clear();
    }
  }

  /// The files kept beside each script, by script and name, as stored.
  final files = <String, Map<String, Uint8List>>{};

  /// Each account's personal files, by `<account>/<project>/<name>`, as
  /// stored.
  final personal = <String, Uint8List>{};

  /// What each account has seen of each script, by script and account, as
  /// stored.
  final seen = <String, Map<String, CloudSeen>>{};

  /// Accounts whose access was taken back.
  final revoked = <String>{};

  /// Each account's role on every project; owner when not given.
  final roles = <String, CloudRole>{};

  /// The display name each account picked.
  final names = <String, String>{};

  /// While set, every call fails as if the network were down.
  bool offline = false;

  /// What [FakeCloud.minimumBuild] answers.
  int minimumBuild = 0;

  /// The next commit is made, but its reply is lost on the way back.
  bool loseNextCommitReply = false;

  /// While set, new batches are refused: the owner's storage is full.
  bool full = false;

  /// What [CloudStorageSpace.storageUse] answers.
  CloudStorageUse storageUse = const CloudStorageUse(
    activeBytes: 0,
    activeQuota: 100 * 1024 * 1024,
    usedBytes: 0,
    quota: 1024 * 1024 * 1024,
  );

  /// What [CloudStorageSpace.largestScripts] lists, largest first.
  var scriptSizes = <CloudScriptSize>[];

  /// While set, new pictures are refused: the owner's space is past where
  /// pictures stop.
  bool picturesFull = false;

  /// While set, new batches are refused: too many in the last minute.
  bool busy = false;

  /// Accounts whose new batches are refused, as by a plan that doesn't
  /// cover them (their own, or a shared project owner's Collab).
  final unpaid = <String>{};

  /// How many commits were made, replays included.
  var commitCalls = 0;

  /// How many pulls were asked for.
  var pullCalls = 0;

  /// How many pulls each account asked for.
  final pullsBy = <String, int>{};

  /// How many of the newest batches retiring history always keeps (the
  /// real cloud keeps a time window instead).
  var retainedBatches = 0;

  /// Snapshot uploads that were registered, or not.
  var baselineUploads = 0;

  /// Runs once, after the next baseline upload and before it is registered:
  /// another device's registration lands in between.
  Future<void> Function()? beforeRegistering;

  /// The account that owns every project, for telling the owner's activity
  /// apart.
  String? ownerId;

  /// The cloud's clock, for activity.
  DateTime Function() now = DateTime.now;

  /// The live channels joined, by script id, and a project's by
  /// `project:` and its id.
  final live = <String, List<FakeLiveChannel>>{};

  /// While set, joining a live channel is refused, as over a limit.
  bool refuseLive = false;

  /// Every live message sent, in order.
  final liveSent = <LiveMessage>[];

  /// Fails every live channel of [scriptId], as the service failing: none
  /// hears the others drop off.
  void failLive(String scriptId) {
    final channels = live.remove(scriptId) ?? const <FakeLiveChannel>[];
    for (final channel in channels) {
      channel._messages.addError(const CloudUnavailable('channel dropped'));
    }
  }

  /// Drops device [deviceId] off script [scriptId]'s channel, as a lost
  /// connection: the others are told it is gone, and its channel fails.
  void dropLive(String scriptId, String deviceId) {
    for (final channel in List.of(
      live[scriptId] ?? const <FakeLiveChannel>[],
    )) {
      if (channel.deviceId == deviceId) {
        live[scriptId]!.remove(channel);
        channel._messages.addError(const CloudUnavailable('channel dropped'));
        channel._gone();
      }
    }
  }
}

/// A live channel on a [FakeServer]: what one device sends, the others in
/// the same script get, at once.
class FakeLiveChannel implements LiveChannel {
  FakeLiveChannel(this._server, this.scriptId, this.deviceId);

  final FakeServer _server;
  final String scriptId;
  final String deviceId;
  final _messages = StreamController<LiveMessage>.broadcast(sync: true);

  @override
  Stream<LiveMessage> get messages => _messages.stream;

  @override
  Future<void> send(LiveMessage message) async {
    _server.liveSent.add(message);
    for (final other in List.of(
      _server.live[scriptId] ?? const <FakeLiveChannel>[],
    )) {
      if (other != this && !other._messages.isClosed) {
        other._messages.add(message);
      }
    }
  }

  @override
  Future<void> leave() async {
    if (_server.live[scriptId]?.remove(this) ?? false) _gone();
    if (!_messages.isClosed) await _messages.close();
  }

  /// Tells the others this device is on the channel, and (once it listens)
  /// this device who was on it already, as presence does.
  void _joined(List<FakeLiveChannel> others) {
    for (final other in others) {
      if (!other._messages.isClosed) other._messages.add(LiveHere(deviceId));
    }
    unawaited(
      Future(() {
        for (final other in others) {
          if (!_messages.isClosed &&
              (_server.live[scriptId]?.contains(other) ?? false)) {
            _messages.add(LiveHere(other.deviceId));
          }
        }
      }),
    );
  }

  /// Tells the others this device is no longer on the channel, as presence
  /// does.
  void _gone() {
    for (final other in List.of(
      _server.live[scriptId] ?? const <FakeLiveChannel>[],
    )) {
      if (other != this && !other._messages.isClosed) {
        other._messages.add(LiveGone(deviceId));
      }
    }
  }
}

/// A device's view of a [FakeServer], signed in as [userId].
class FakeCloud
    implements
        CloudAppVersions,
        CloudDirectory,
        CloudDocumentStore,
        CloudFileStore,
        CloudPersonalStore,
        CloudSeenStore,
        CloudStorageSpace,
        LiveCollaborationTransport {
  FakeCloud(this.server, this.userId);

  final FakeServer server;
  final String userId;

  void _check() {
    if (server.offline) throw const CloudUnavailable('offline');
    if (server.revoked.contains(userId)) {
      throw const CloudAccessDenied('revoked');
    }
  }

  FakeScript _script(String id) {
    _check();
    final script = server.scripts[id];
    if (script == null) throw CloudNotFound('no script $id');
    if (script.deleted) throw CloudGone('script $id was deleted');
    return script;
  }

  @override
  Future<List<CloudProject>> projects() async {
    _check();
    return [
      for (final MapEntry(:key, :value) in server.projects.entries)
        CloudProject(
          id: key,
          title: value.title,
          ownerId: userId,
          role: server.roles[userId] ?? CloudRole.owner,
          updatedAt: DateTime(2026),
          deletedAt: value.deleted ? DateTime(2026) : null,
        ),
    ];
  }

  @override
  Future<List<CloudScript>> scripts() async {
    _check();
    return [
      for (final s in server.scripts.values)
        CloudScript(
          id: s.id,
          title: s.title,
          projectId: s.projectId,
          role: scriptRole(s),
          lastPosition: s.lastPosition,
          updatedAt: s.updatedAt,
          deletedAt: s.deleted ? s.deletedAt ?? DateTime(2026) : null,
          resetPosition: s.resetPosition,
        ),
    ];
  }

  @override
  Future<void> claimProject(String id, String title) async {
    _check();
    server.projects.putIfAbsent(id, () => (title: title, deleted: false));
  }

  @override
  Future<void> addScript(
    String id,
    String projectId,
    String title, {
    bool production = false,
  }) async {
    _check();
    final role = server.roles[userId] ?? CloudRole.owner;
    if (!role.atLeast(production ? CloudRole.producer : CloudRole.editor)) {
      throw CloudAccessDenied('$userId may not add files');
    }
    final existing = server.scripts[id];
    if (existing != null) {
      if (existing.deleted) throw CloudGone('script $id was deleted');
      if (production && !existing.production) {
        if (!scriptRole(existing).atLeast(CloudRole.editor)) {
          throw CloudAccessDenied('$userId may not write $id');
        }
        existing.production = true;
      }
      return;
    }
    server.scripts[id] = FakeScript(id, projectId, title)
      ..production = production
      ..updatedAt = server.now();
  }

  /// This account's role in [script], as the cloud's `script_role` gives
  /// it: a producer edits plans and views the rest.
  CloudRole scriptRole(FakeScript script) {
    final role = server.roles[userId] ?? CloudRole.owner;
    if (role != CloudRole.producer) return role;
    return script.production ? CloudRole.editor : CloudRole.viewer;
  }

  @override
  Future<void> renameProject(String id, String title) async {
    _check();
    final project = server.projects[id]!;
    server.projects[id] = (title: title, deleted: project.deleted);
  }

  @override
  Future<void> renameScript(String id, String title) async =>
      _script(id).title = title;

  @override
  Future<void> moveScript(String id, String projectId) async =>
      _script(id).projectId = projectId;

  @override
  Future<void> deleteProject(String id) async {
    _check();
    server.projects[id] = (title: server.projects[id]!.title, deleted: true);
    for (final s in server.scripts.values) {
      if (s.projectId == id) s.deleted = true;
    }
  }

  @override
  Future<void> deleteScript(String id) async => _script(id)
    ..deleted = true
    ..deletedAt = server.now();

  @override
  Future<void> restoreScript(String id) async {
    _check();
    final script = server.scripts[id];
    if (script == null) throw CloudNotFound('no script $id');
    if (!script.deleted) return;
    script
      ..deleted = false
      ..deletedAt = null
      ..updatedAt = server.now();
    if (script.batches.isEmpty) script.prunedThrough = 0;
  }

  @override
  Future<int> minimumBuild() async {
    if (server.offline) throw const CloudUnavailable('offline');
    return server.minimumBuild;
  }

  @override
  Future<CloudStorageUse> storageUse() async {
    _check();
    return server.storageUse;
  }

  @override
  Future<List<CloudScriptSize>> largestScripts({int limit = 20}) async {
    _check();
    return server.scriptSizes.take(limit).toList();
  }

  @override
  Future<void> requestArchive(String scriptId) async =>
      _script(scriptId).archiveRequestedAt = DateTime.now();

  @override
  Future<String> shareProject(String id, String email, CloudRole role) async {
    _check();
    return email;
  }

  @override
  Future<void> revokeProject(String id, String userId) async =>
      server.revoked.add(userId);

  @override
  Future<List<CloudMember>> projectMembers(String id) async => const [];

  @override
  Future<bool> hasProject(String id) async {
    if (server.offline) throw const CloudUnavailable('offline');
    return !server.revoked.contains(userId) && server.projects.containsKey(id);
  }

  @override
  Future<String?> displayName() async {
    _check();
    return server.names[userId];
  }

  @override
  Future<void> setDisplayName(String name) async {
    _check();
    final trimmed = name.trim();
    if (trimmed.isEmpty) {
      server.names.remove(userId);
    } else {
      server.names[userId] = trimmed;
    }
  }

  @override
  Future<List<CloudPerson>> projectPeople(String id) async {
    _check();
    CloudPerson person(String user, CloudRole role) => CloudPerson(
      userId: user,
      email: '$user@example.com',
      role: role,
      hasKey: true,
      name: server.names[user],
    );
    final owner = server.ownerId ?? userId;
    return [
      person(owner, CloudRole.owner),
      for (final MapEntry(:key, :value) in server.roles.entries)
        if (key != owner) person(key, value),
    ];
  }

  @override
  Future<void> registerPeer(
    String scriptId, {
    required String peerId,
    required String deviceId,
    String? personPeerId,
  }) async {
    _script(scriptId).peers[peerId] = CloudPeer(
      peerId: peerId,
      userId: userId,
      deviceId: deviceId,
      personPeerId: personPeerId,
    );
  }

  @override
  Future<List<CloudPeer>> peers(String scriptId) async =>
      _script(scriptId).peers.values.toList();

  @override
  Future<int> commitBatch(
    String scriptId, {
    required String batchId,
    required String peerId,
    required int framingVersion,
    required int changeVersion,
    required int changeCount,
    required Uint8List payload,
  }) async {
    final script = _script(scriptId);
    server.commitCalls++;
    if (!script.peers.containsKey(peerId)) {
      throw CloudAccessDenied('peer $peerId is not registered');
    }
    var position = script.batches
        .where((b) => b.batchId == batchId)
        .firstOrNull
        ?.position;
    if (position == null) {
      if (server.busy) throw const CloudBusy('too many batches');
      if (server.full) throw const CloudFull('storage is full');
      if (server.unpaid.contains(userId)) {
        throw const CloudUnpaid('sync is not paid for on this account');
      }
      position = ++script.lastPosition;
      script.updatedAt = server.now();
      script.batches.add(
        CommittedBatch(
          position: position,
          batchId: batchId,
          peerId: peerId,
          framingVersion: framingVersion,
          changeVersion: changeVersion,
          payload: payload,
          byViewer: scriptRole(script) == CloudRole.viewer,
        ),
      );
    }
    if (server.loseNextCommitReply) {
      server.loseNextCommitReply = false;
      throw const CloudUnavailable('reply lost');
    }
    return position;
  }

  @override
  Future<List<CommittedBatch>> batchesAfter(
    String scriptId,
    int after, {
    int limit = 200,
  }) async {
    final script = _script(scriptId);
    server.pullCalls++;
    server.pullsBy[userId] = (server.pullsBy[userId] ?? 0) + 1;
    if (after < script.prunedThrough) {
      throw CloudCompacted('compacted past $after');
    }
    return script.batches.where((b) => b.position > after).take(limit).toList();
  }

  @override
  Future<void> setCheckpoint(
    String scriptId, {
    required String deviceId,
    required int position,
    String? sceneId,
  }) async {
    _script(scriptId).checkpoints[deviceId] = CloudCheckpoint(
      deviceId: deviceId,
      userId: userId,
      position: position,
      lastActiveAt: DateTime(2026),
      sceneId: sceneId,
    );
  }

  @override
  Future<List<CloudCheckpoint>> checkpoints(String scriptId) async =>
      _script(scriptId).checkpoints.values.toList();

  @override
  Future<void> reportActivity(
    String scriptId, {
    required String deviceId,
    String? place,
    bool edited = false,
    bool quick = false,
  }) async {
    final script = _script(scriptId);
    script.closed.remove(deviceId);
    final writer = script.peers.values
        .where((p) => p.deviceId == deviceId && !p.isAssistant)
        .map((p) => p.peerId)
        .firstOrNull;
    script.activity[deviceId] = CloudActivity(
      scriptId: scriptId,
      deviceId: deviceId,
      userId: userId,
      openAt: server.now(),
      place: place,
      writerId: writer,
      byOwner: userId == server.ownerId,
      editedAt: edited ? server.now() : script.activity[deviceId]?.editedAt,
      quick: quick,
    );
  }

  @override
  Future<void> leaveActivity(
    String scriptId, {
    required String deviceId,
    bool closed = true,
  }) async {
    final script = _script(scriptId);
    final a = script.activity[deviceId];
    if (a == null || a.userId != userId) return;
    script.activity[deviceId] = CloudActivity(
      scriptId: a.scriptId,
      deviceId: a.deviceId,
      userId: a.userId,
      openAt: a.openAt,
      place: a.place,
      writerId: a.writerId,
      byOwner: a.byOwner,
      editedAt: a.editedAt,
      away: true,
    );
    if (closed) script.closed.add(deviceId);
  }

  @override
  Future<List<CloudActivity>> recentActivity({
    Duration within = const Duration(minutes: 30),
  }) async {
    _check();
    final since = server.now().subtract(within);
    return [
      for (final script in server.scripts.values)
        if (!script.deleted)
          for (final a in script.activity.values)
            if (a.openAt.isAfter(since) && !script.closed.contains(a.deviceId))
              CloudActivity(
                scriptId: a.scriptId,
                deviceId: a.deviceId,
                userId: a.userId,
                openAt: a.openAt,
                place: a.place,
                writerId: a.writerId,
                byOwner: a.byOwner,
                editedAt: a.editedAt,
                quick: a.quick,
                away: a.away,
                asOf: server.now(),
              ),
    ]..sort((a, b) => b.openAt.compareTo(a.openAt));
  }

  @override
  Future<CloudBaseline?> currentBaseline(String scriptId) async {
    final script = _script(scriptId);
    final baseline = script.baseline;
    if (baseline == null) return null;
    return CloudBaseline(
      snapshotId: baseline.snapshotId,
      coversPosition: baseline.coversPosition,
      snapshotVersion: baseline.snapshotVersion,
      byteSize: baseline.byteSize,
      sha256: baseline.sha256,
      versionVector: baseline.versionVector,
      resetPosition: script.resetPosition,
    );
  }

  @override
  Future<void> putBaseline(
    String scriptId, {
    required String snapshotId,
    required Uint8List snapshot,
    required Uint8List versionVector,
    required int snapshotVersion,
    required int coversPosition,
    String? expected,
    bool reset = false,
  }) async {
    final script = _script(scriptId);
    if (reset && (server.roles[userId] ?? CloudRole.owner) != CloudRole.owner) {
      throw CloudAccessDenied('$userId does not own the project');
    }
    script.baselines[snapshotId] = snapshot;
    server.baselineUploads++;
    if (server.beforeRegistering case final between?) {
      server.beforeRegistering = null;
      await between();
    }
    if (!reset && script.baseline?.snapshotId != expected) {
      throw const CloudConflict('baseline changed');
    }
    if (coversPosition > script.lastPosition ||
        coversPosition < (script.baseline?.coversPosition ?? 0)) {
      throw CloudInvalid('position $coversPosition');
    }
    if (script.previous case final previous?) {
      script.retired.add(previous.snapshotId);
    }
    script.previous = script.baseline;
    script.baseline = CloudBaseline(
      snapshotId: snapshotId,
      coversPosition: coversPosition,
      snapshotVersion: snapshotVersion,
      byteSize: snapshot.length,
      sha256: '',
      versionVector: versionVector,
    );
    if (reset) script.resetPosition = coversPosition;
  }

  @override
  Future<List<String>> retireHistory(
    String scriptId,
    String verified, {
    bool idle = false,
  }) async {
    final script = _script(scriptId);
    if (script.baseline?.snapshotId != verified) return const [];
    final cut = idle ? script.baseline : script.previous;
    if (cut != null) {
      var cutoff = cut.coversPosition;
      if (server.retainedBatches > 0) {
        final keep = script.lastPosition - server.retainedBatches;
        if (keep < cutoff) cutoff = keep;
      }
      if (cutoff > script.prunedThrough) {
        script.batches.removeWhere((b) => b.position <= cutoff);
        script.prunedThrough = cutoff;
      }
    }
    return List.of(script.retired);
  }

  @override
  Future<void> removeBaseline(String scriptId, String snapshotId) async {
    final script = _script(scriptId);
    script.baselines.remove(snapshotId);
    script.retired.remove(snapshotId);
  }

  @override
  Future<void> discardUpload(String scriptId, String snapshotId) async {
    final script = _script(scriptId);
    if (script.baseline?.snapshotId == snapshotId ||
        script.previous?.snapshotId == snapshotId) {
      throw CloudAccessDenied('$snapshotId is a baseline');
    }
    script.baselines.remove(snapshotId);
  }

  @override
  Future<Uint8List> downloadBaseline(
    String scriptId,
    CloudBaseline baseline,
  ) async => _script(scriptId).baselines[baseline.snapshotId]!;

  @override
  Future<void> putFile(String scriptId, String name, Uint8List bytes) async {
    _script(scriptId);
    if (server.files[scriptId]?.containsKey(name) ?? false) return;
    if (server.picturesFull) {
      throw const CloudFull('Pictures stop at 90% of the space');
    }
    server.files.putIfAbsent(scriptId, () => {})[name] = bytes;
  }

  @override
  Future<Uint8List?> getFile(String scriptId, String name) async {
    _check();
    return server.files[scriptId]?[name];
  }

  @override
  Future<CloudSeen?> seenRecord(String scriptId) async {
    _script(scriptId);
    return server.seen[scriptId]?[userId];
  }

  @override
  Future<int?> putSeen(
    String scriptId,
    Uint8List record, {
    required int over,
  }) async {
    _script(scriptId);
    final records = server.seen.putIfAbsent(scriptId, () => {});
    if ((records[userId]?.version ?? 0) != over) return null;
    records[userId] = CloudSeen(record, over + 1);
    return over + 1;
  }

  @override
  Future<void> removeFile(String scriptId, String name) async {
    _check();
    server.files[scriptId]?.remove(name);
  }

  @override
  Future<void> putPersonal(
    String projectId,
    String name,
    Uint8List bytes,
  ) async {
    _check();
    if (!server.projects.containsKey(projectId)) {
      throw const CloudAccessDenied('Not in this project');
    }
    if (server.picturesFull) {
      throw const CloudFull('Pictures stop at 90% of the space');
    }
    server.personal['$userId/$projectId/$name'] = bytes;
  }

  @override
  Future<Uint8List?> getPersonal(String projectId, String name) async {
    _check();
    return server.personal['$userId/$projectId/$name'];
  }

  @override
  Future<void> removePersonal(String projectId, String name) async {
    _check();
    server.personal.remove('$userId/$projectId/$name');
  }

  @override
  Future<List<String>> listPersonal(String projectId, String folder) async {
    _check();
    final prefix = '$userId/$projectId/$folder/';
    return [
      for (final key in server.personal.keys)
        if (key.startsWith(prefix) &&
            !key.substring(prefix.length).contains('/'))
          key.substring(prefix.length),
    ];
  }

  @override
  Future<List<String>> listFiles(String scriptId, String folder) async {
    _check();
    final prefix = '$folder/';
    return [
      for (final name in server.files[scriptId]?.keys ?? const <String>[])
        if (name.startsWith(prefix) &&
            !name.substring(prefix.length).contains('/'))
          name.substring(prefix.length),
    ];
  }

  @override
  Future<LiveChannel> join(String scriptId, {required String deviceId}) async {
    _script(scriptId);
    if (server.refuseLive) throw const CloudBusy('too many connections');
    final channel = FakeLiveChannel(server, scriptId, deviceId);
    final others = List.of(server.live[scriptId] ?? const <FakeLiveChannel>[]);
    server.live.putIfAbsent(scriptId, () => []).add(channel);
    channel._joined(others);
    return channel;
  }

  @override
  Future<LiveChannel> joinProject(
    String projectId, {
    required String deviceId,
  }) async {
    _check();
    final project = server.projects[projectId];
    if (project == null || project.deleted) {
      throw CloudNotFound('no project $projectId');
    }
    if (server.refuseLive) throw const CloudBusy('too many connections');
    final topic = 'project:$projectId';
    final channel = FakeLiveChannel(server, topic, deviceId);
    final others = List.of(server.live[topic] ?? const <FakeLiveChannel>[]);
    server.live.putIfAbsent(topic, () => []).add(channel);
    channel._joined(others);
    return channel;
  }
}

/// Signs in without a server: [account] is whoever the test says. With
/// [confirming] set, a new account waits for the code in [codes] (what the
/// cloud would have emailed), and so does a password reset.
class FakeAuth implements CloudAuth, CloudDeletedAccounts {
  FakeAuth([this.account]);

  @override
  CloudAccount? account;

  /// Whether new accounts confirm their address before signing in.
  bool confirming = false;

  /// The last code emailed to each address.
  final codes = <String, String>{};

  /// Each address's password, and whether it is confirmed.
  final _passwords = <String, String>{};
  final _confirmed = <String>{};
  var _sent = 0;

  @override
  Stream<CloudAccount?> get accountChanges => const Stream.empty();

  void _email(String email) => codes[email] = '${100000 + ++_sent}';

  @override
  Future<CloudAccount> signIn({
    required String email,
    required String password,
  }) async {
    final known = _passwords[email];
    if (known != null && known != password) {
      throw const CloudAccessDenied('Invalid login credentials');
    }
    if (known != null && !_confirmed.contains(email)) {
      throw const CloudUnconfirmed('Email not confirmed');
    }
    return account = CloudAccount(id: email, email: email);
  }

  @override
  Future<CloudAccount> signUp({
    required String email,
    required String password,
  }) async {
    _passwords[email] = password;
    if (!confirming) {
      _confirmed.add(email);
      return signIn(email: email, password: password);
    }
    _email(email);
    throw const CloudUnconfirmed('Confirm the email address to sign in');
  }

  String _take(String email, String code) {
    if (codes[email] != code) {
      throw const CloudInvalid('That code is wrong or has expired.');
    }
    codes.remove(email);
    return email;
  }

  @override
  Future<CloudAccount> confirmEmail({
    required String email,
    required String code,
  }) async {
    _confirmed.add(_take(email, code));
    return account = CloudAccount(id: email, email: email);
  }

  @override
  Future<void> resendConfirmation(String email) async => _email(email);

  @override
  Future<void> sendPasswordReset(String email) async => _email(email);

  @override
  Future<CloudAccount> resetPassword({
    required String email,
    required String code,
    required String password,
  }) async {
    _take(email, code);
    _passwords[email] = password;
    _confirmed.add(email);
    return account = CloudAccount(id: email, email: email);
  }

  @override
  Future<void> signOut() async => account = null;

  /// The accounts deleted.
  final deleted = <String>[];

  @override
  Future<void> deleteAccount() async {
    deleted.add(account!.id);
    account = null;
  }

  /// While set, [accountDeleted] fails as if the network were down.
  bool offline = false;

  @override
  Future<bool> accountDeleted(String accountId) async {
    if (offline) throw const CloudUnavailable('offline');
    return deleted.contains(accountId);
  }
}

/// Billing without a seller: [subscriptions] says what each app's sync is,
/// and a checkout pays at once unless [paying] is off; a plan bought gives
/// sync in every app in [subscriptions], and Collab gives sharing too.
/// [portal] is null until something was bought.
class FakeBilling implements CloudBilling {
  FakeBilling({this.paying = true});

  /// Each app's subscription; an app not here is free.
  final subscriptions = <String, SyncSubscription>{};

  /// Whether a checkout pays (as the browser would, later); otherwise the
  /// subscription stays as it was.
  bool paying;

  /// What [refreshSubscription] finds, set by a checkout that paid.
  final _paid = <String, SyncSubscription>{};

  /// How often each method was called, for tests.
  var checkouts = 0, refreshes = 0;

  Uri? portal;

  /// The plan bought, once refreshed; what [paidPlans] lists.
  SyncPlan? plan;
  SyncPlan? _paidPlan;

  @override
  Future<SyncSubscription> syncSubscription(String app) async =>
      subscriptions[app] ?? SyncSubscription.free;

  @override
  @Deprecated('Use checkoutPlan')
  Future<Uri> checkout(String app, {Uri? returnUrl}) async {
    checkouts++;
    if (paying) {
      _paid[app] = SyncSubscription(
        required: true,
        allowed: true,
        status: SubscriptionStatus.active,
        activeUntil: DateTime.now().add(const Duration(days: 365)),
      );
      portal = Uri.parse('https://polar.test/portal');
    }
    return Uri.parse('https://polar.test/checkout/$app');
  }

  @override
  Future<Uri?> checkoutPlan(SyncPlan plan, {Uri? returnUrl}) async {
    checkouts++;
    final changing = this.plan != null;
    if (this.plan == plan) return null;
    if (paying || changing) {
      _paidPlan = plan;
      final until = DateTime.now().add(const Duration(days: 365));
      for (final app in {...subscriptions.keys, ..._paid.keys}) {
        final was = subscriptions[app] ?? SyncSubscription.free;
        _paid[app] = SyncSubscription(
          required: was.required,
          allowed: true,
          status: SubscriptionStatus.active,
          activeUntil: until,
          plan: plan,
          collabRequired: was.collabRequired,
          collab: plan == SyncPlan.sluggerCollab || !was.collabRequired,
        );
      }
      portal = Uri.parse('https://polar.test/portal');
    }
    return changing
        ? null
        : Uri.parse('https://polar.test/checkout/${plan.key}');
  }

  /// The extra space bought, in units of 5 GB; [buySpace] sets it.
  var spaceUnits = 0;

  @override
  Future<Uri?> buySpace(int units, {Uri? returnUrl}) async {
    final first = spaceUnits == 0 && units > 0;
    spaceUnits = units;
    return first ? Uri.parse('https://polar.test/checkout/space') : null;
  }

  @override
  Future<List<PaidPlan>> paidPlans() async => [
    if (plan case final plan?)
      PaidPlan(
        plan: plan,
        activeUntil: subscriptions.values
            .map((s) => s.activeUntil)
            .nonNulls
            .firstOrNull,
      ),
  ];

  @override
  Future<Uri?> subscriptionPortal({Uri? returnUrl}) async => portal;

  @override
  Future<void> refreshSubscription() async {
    refreshes++;
    subscriptions.addAll(_paid);
    plan = _paidPlan ?? plan;
  }

  /// The purchases sent to [saveStorePurchase], in order.
  final storePurchases = <StorePurchase>[];

  /// What [saveStorePurchase] answers for a purchase id; saved when absent.
  final storeAnswers = <String, StorePurchaseResult>{};

  /// Thrown by [saveStorePurchase] while set, as when the cloud can't be
  /// reached.
  Exception? storeError;

  /// What [storePlans] lists.
  var storePlanList = <StorePlan>[];

  @override
  Future<StorePurchaseResult> saveStorePurchase(StorePurchase purchase) async {
    storePurchases.add(purchase);
    if (storeError case final error?) throw error;
    return storeAnswers[purchase.id] ?? StorePurchaseResult.saved;
  }

  @override
  Future<List<StorePlan>> storePlans() async => storePlanList;
}
