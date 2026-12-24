import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:http/http.dart' show ClientException;
import 'package:supabase/supabase.dart';

import 'cloud_services.dart';
import 'cloud_types.dart';
import 'log_archive.dart';

part 'supabase_live.dart';
part 'supabase_relay.dart';

/// The cloud on Supabase: auth, the directory and the change log over one
/// [SupabaseClient]. Every write goes through the database functions of
/// anttila_supabase's `supabase/migrations/`, which check the caller's role;
/// reads go through row-level security. Nothing outside `lib/cloud/` sees a Supabase type.
class SupabaseCloud
    implements
        CloudAppVersions,
        CloudAuth,
        CloudBilling,
        CloudDeletedAccounts,
        CloudDirectory,
        CloudDocumentStore,
        CloudFileStore,
        CloudKeyStore,
        CloudPersonalStore,
        CloudProblemReports,
        CloudSyncLogs,
        CloudRelay,
        CloudSeenStore,
        CloudStorageSpace,
        LiveCollaborationTransport {
  SupabaseCloud(this._client, {required this.appSchema});

  final SupabaseClient _client;

  /// The database schema holding this app's tables and functions, its keys
  /// among them. What every app shares (the list of devices, display names)
  /// is in `identity`, so one Supabase project can serve several apps and an
  /// app can later move to a project of its own.
  final String appSchema;

  // ---- Auth -----------------------------------------------------------------

  @override
  CloudAccount? get account => _account(_client.auth.currentUser);

  @override
  Stream<CloudAccount?> get accountChanges => _client.auth.onAuthStateChange
      .map((state) => _account(state.session?.user));

  @override
  Future<CloudAccount> signUp({
    required String email,
    required String password,
  }) => _call(() async {
    final response = await _client.auth.signUp(
      email: email,
      password: password,
    );
    return _signedIn(response);
  });

  @override
  Future<CloudAccount> signIn({
    required String email,
    required String password,
  }) => _call(() async {
    try {
      final response = await _client.auth.signInWithPassword(
        email: email,
        password: password,
      );
      return _signedIn(response);
    } on AuthException catch (error) {
      if (error.code == 'email_not_confirmed') {
        throw CloudUnconfirmed(error.message);
      }
      rethrow;
    }
  });

  @override
  Future<CloudAccount> confirmEmail({
    required String email,
    required String code,
  }) => _call(() async {
    final response = await _verify(email, code, OtpType.signup);
    return _signedIn(response);
  });

  @override
  Future<void> resendConfirmation(String email) => _call(() async {
    await _client.auth.resend(email: email, type: OtpType.signup);
  });

  @override
  Future<void> sendPasswordReset(String email) =>
      _call(() => _client.auth.resetPasswordForEmail(email));

  @override
  Future<CloudAccount> resetPassword({
    required String email,
    required String code,
    required String password,
  }) => _call(() async {
    final response = await _verify(email, code, OtpType.recovery);
    final account = _signedIn(response);
    await _client.auth.updateUser(UserAttributes(password: password));
    return account;
  });

  @override
  Future<void> signOut() => _call(() => _client.auth.signOut());

  @override
  Future<void> deleteAccount() => _call(() async {
    try {
      await _client.functions.invoke('delete-account');
    } on FunctionException catch (error) {
      final status = error.status;
      throw status == 401 || status == 403
          ? CloudAccessDenied('${error.details}')
          : CloudUnavailable('${error.details}');
    }
    // The session ended with the account; only this device's copy is left.
    await _client.auth.signOut(scope: SignOutScope.local);
  });

  Future<AuthResponse> _verify(String email, String code, OtpType type) async {
    try {
      return await _client.auth.verifyOTP(
        email: email,
        token: code,
        type: type,
      );
    } on AuthException catch (error) {
      if (error.code == 'otp_expired') {
        throw const CloudInvalid('That code is wrong or has expired.');
      }
      rethrow;
    }
  }

  static CloudAccount? _account(User? user) =>
      user == null ? null : CloudAccount(id: user.id, email: user.email);

  static CloudAccount _signedIn(AuthResponse response) {
    final user = response.session?.user;
    if (user == null) {
      // Sign-up that waits for the address to be confirmed.
      throw const CloudUnconfirmed('Confirm the email address to sign in');
    }
    return _account(user)!;
  }

  // ---- Directory ------------------------------------------------------------

  @override
  Future<List<CloudProject>> projects() => _call(() async {
    final rows = await _rows(_app.rpc('list_projects'));
    return [
      for (final row in rows)
        CloudProject(
          id: row['id'] as String,
          title: row['title'] as String,
          ownerId: row['owner_id'] as String,
          role: _role(row['role'])!,
          updatedAt: DateTime.parse(row['updated_at'] as String),
          deletedAt: _time(row['deleted_at']),
          keyVersion: row['key_version'] as int?,
        ),
    ];
  });

  @override
  Future<List<CloudScript>> scripts() => _call(() async {
    final rows = await _rows(_app.rpc('list_scripts'));
    return [
      for (final row in rows)
        CloudScript(
          id: row['id'] as String,
          title: row['title'] as String,
          projectId: row['project_id'] as String,
          role: _role(row['role'])!,
          lastPosition: (row['last_position'] as num).toInt(),
          updatedAt: DateTime.parse(row['updated_at'] as String),
          deletedAt: _time(row['deleted_at']),
          keyVersion: row['key_version'] as int?,
          resetPosition: (row['reset_position'] as num?)?.toInt() ?? 0,
        ),
    ];
  });

  @override
  Future<void> claimProject(String id, String title) =>
      _rpc('claim_project', {'p_id': id, 'p_title': title});

  @override
  Future<void> addScript(
    String id,
    String projectId,
    String title, {
    bool production = false,
  }) => _rpc(production ? 'add_production_plan' : 'add_script', {
    'p_id': id,
    'p_project': projectId,
    'p_title': title,
  });

  @override
  Future<void> renameProject(String id, String title) =>
      _rpc('rename_project', {'p_id': id, 'p_title': title});

  @override
  Future<void> renameScript(String id, String title) =>
      _rpc('rename_script', {'p_id': id, 'p_title': title});

  @override
  Future<void> moveScript(String id, String projectId) =>
      _rpc('move_script', {'p_id': id, 'p_project': projectId});

  @override
  Future<void> deleteProject(String id) => _rpc('delete_project', {'p_id': id});

  @override
  Future<void> deleteScript(String id) => _rpc('delete_script', {'p_id': id});

  @override
  Future<void> restoreScript(String id) => _rpc('restore_script', {'p_id': id});

  @override
  Future<String> shareProject(String id, String email, CloudRole role) async =>
      await _rpc('share_project', {
            'p_id': id,
            'p_email': email,
            'p_role': role.name,
          })
          as String;

  @override
  Future<void> revokeProject(String id, String userId) =>
      _rpc('revoke_project', {'p_id': id, 'p_user': userId});

  @override
  Future<List<CloudMember>> projectMembers(String id) => _call(() async {
    final rows = await _rows(
      _app
          .from('project_members')
          .select('user_id, role, certificate')
          .eq('project_id', id),
    );
    return [
      for (final row in rows)
        CloudMember(
          userId: row['user_id'] as String,
          role: CloudRole.parse(row['role'] as String),
          certificate: row['certificate'] as String?,
        ),
    ];
  });

  @override
  Future<List<CloudPerson>> projectPeople(String id) async {
    final rows = await _rpc('project_people', {'p_id': id}) as List;
    return [
      for (final row in rows.cast<Map<String, dynamic>>())
        CloudPerson(
          userId: row['user_id'] as String,
          email: row['email'] as String,
          role: CloudRole.parse(row['role'] as String),
          hasKey: row['has_key'] as bool,
          name: row['display_name'] as String?,
        ),
    ];
  }

  @override
  Future<String?> displayName() async =>
      await _rpc('my_display_name', const {}) as String?;

  @override
  Future<void> setDisplayName(String name) =>
      _rpc('set_display_name', {'p_name': name});

  @override
  Future<bool> hasProject(String id) => _call(() async {
    final rows = await _rows(_app.from('projects').select('id').eq('id', id));
    return rows.isNotEmpty;
  });

  // ---- Keys -----------------------------------------------------------------

  @override
  Future<CloudAccountKey?> accountKey() => _call(() async {
    final me = _client.auth.currentUser?.id;
    if (me == null) throw const CloudAccessDenied('Not signed in');
    final keys = await _rows(
      _app.from('account_keys').select('public_key').eq('user_id', me),
    );
    if (keys.isEmpty) return null;
    final recovery = await _rows(
      _app
          .from('account_recovery')
          .select('wrapped_key, confirmed_at')
          .eq('user_id', me),
    );
    return CloudAccountKey(
      publicKey: keys.single['public_key'] as String,
      wrappedKey: recovery.isEmpty
          ? ''
          : recovery.single['wrapped_key'] as String,
      recoveryConfirmed:
          recovery.isNotEmpty && recovery.single['confirmed_at'] != null,
    );
  });

  @override
  Future<void> putAccountKey(String publicKey, String wrappedKey) => _rpc(
    'put_account_key',
    {'p_public_key': publicKey, 'p_wrapped_key': wrappedKey},
  );

  @override
  Future<void> confirmRecovery() => _rpc('confirm_recovery', {});

  @override
  Future<String?> publicKeyOf(String userId) => _call(() async {
    final rows = await _rows(
      _app.from('account_keys').select('public_key').eq('user_id', userId),
    );
    return rows.isEmpty ? null : rows.single['public_key'] as String;
  });

  @override
  Future<({String userId, String publicKey})?> projectOwnerKey(
    String projectId,
  ) => _call(() async {
    final rows = await _rows(
      _app.from('projects').select('owner_id').eq('id', projectId),
    );
    if (rows.isEmpty) return null;
    final owner = rows.single['owner_id'] as String;
    final publicKey = await publicKeyOf(owner);
    return publicKey == null ? null : (userId: owner, publicKey: publicKey);
  });

  @override
  Future<void> certifyMembers(
    String projectId,
    Map<String, String> certificates,
  ) => _rpc('certify_members', {
    'p_project': projectId,
    'p_certificates': certificates,
  });

  @override
  Future<void> requestDeviceKey(
    String deviceId,
    String publicKey, {
    required String commitment,
    String name = '',
  }) => _rpc('request_device_key', {
    'p_device': deviceId,
    'p_public_key': publicKey,
    'p_commitment': commitment,
    'p_name': name,
  });

  @override
  Future<void> offerDeviceNonce(
    String deviceId,
    String publicKey,
    String nonce,
  ) => _rpc('offer_device_nonce', {
    'p_device': deviceId,
    'p_public_key': publicKey,
    'p_nonce': nonce,
  });

  @override
  Future<void> revealDeviceNonce(
    String deviceId,
    String publicKey,
    String approverNonce,
    String nonce,
  ) => _rpc('reveal_device_nonce', {
    'p_device': deviceId,
    'p_public_key': publicKey,
    'p_approver_nonce': approverNonce,
    'p_nonce': nonce,
  });

  @override
  Future<List<DeviceKeyRequest>> deviceKeyRequests() => _call(() async {
    final rows = await _rows(
      _app
          .from('device_key_requests')
          .select(
            'device_id, device_public_key, device_name, requested_at, '
            'commitment, approver_nonce, device_nonce, sealed_key',
          )
          .order('requested_at'),
    );
    return [
      for (final row in rows)
        DeviceKeyRequest(
          deviceId: row['device_id'] as String,
          publicKey: row['device_public_key'] as String,
          name: row['device_name'] as String,
          requestedAt: DateTime.parse(row['requested_at'] as String),
          commitment: row['commitment'] as String?,
          approverNonce: row['approver_nonce'] as String?,
          deviceNonce: row['device_nonce'] as String?,
          sealedKey: row['sealed_key'] as String?,
        ),
    ];
  });

  @override
  Future<void> answerDeviceKey(
    String deviceId,
    String publicKey,
    String sealedKey,
  ) => _rpc('answer_device_key', {
    'p_device': deviceId,
    'p_public_key': publicKey,
    'p_sealed': sealedKey,
  });

  @override
  Future<void> clearDeviceKey(String deviceId) =>
      _rpc('clear_device_key', {'p_device': deviceId});

  @override
  Future<DeviceRegistration> registerDevice(
    String deviceId,
    DevicePlatform platform, {
    String? publicKey,
    String? certificate,
    String? appVersion,
  }) => _call(() async {
    final answer =
        await _rpc('register_device', {
              'p_device': deviceId,
              'p_platform': platform.name,
              'p_public_key': publicKey,
              'p_certificate': certificate,
              'p_app_version': ?appVersion,
            })
            as Map<String, dynamic>;
    return DeviceRegistration(
      number: answer['number'] as int,
      revived: answer['revived'] as bool? ?? false,
    );
  });

  @override
  Future<List<CloudDevice>> devices() => _call(() async {
    final rows = await _rows(_app.rpc('my_devices'));
    return [
      for (final row in rows)
        if (DevicePlatform.parse(row['platform'] as String)
            case final platform?)
          CloudDevice(
            deviceId: row['device_id'] as String,
            platform: platform,
            number: row['number'] as int,
            addedAt: DateTime.parse(row['added_at'] as String),
            lastSeenAt: DateTime.parse(row['last_seen_at'] as String),
            publicKey: row['public_key'] as String?,
            certificate: row['certificate'] as String?,
            sealedAccountKey: row['sealed_account_key'] as String?,
          ),
    ];
  });

  @override
  Future<void> removeDevice(String deviceId) =>
      _rpc('remove_device', {'p_device': deviceId});

  @override
  Future<void> replaceAccountKey({
    required String publicKey,
    required String wrappedKey,
    required Map<(String, int), String> projectKeys,
    required Map<String, KeptDevice> devices,
  }) => _rpc('replace_account_key', {
    'p_public_key': publicKey,
    'p_wrapped_key': wrappedKey,
    'p_project_keys': [
      for (final MapEntry(key: (project, version), value: sealed)
          in projectKeys.entries)
        {'project': project, 'version': version, 'sealed': sealed},
    ],
    'p_devices': {
      for (final MapEntry(key: device, value: kept) in devices.entries)
        device: {'sealed': kept.sealedKey, 'certificate': kept.certificate},
    },
  });

  @override
  Future<List<CloudProjectKey>> projectKeys(String projectId) =>
      _call(() async {
        final rows = await _rows(
          _app
              .from('project_keys')
              .select('version, user_id, sealed_key, rekey')
              .eq('project_id', projectId),
        );
        return [
          for (final row in rows)
            CloudProjectKey(
              version: row['version'] as int,
              userId: row['user_id'] as String,
              sealedKey: row['sealed_key'] as String,
              rekey: row['rekey'] as bool? ?? false,
            ),
        ];
      });

  @override
  Future<void> putProjectKeys(
    String projectId,
    int version,
    Map<String, String> sealedKeys, {
    required bool isNew,
  }) => _rpc('put_project_keys', {
    'p_project': projectId,
    'p_version': version,
    'p_keys': sealedKeys,
    'p_new': isNew,
  });

  @override
  Future<List<CloudScriptKey>> scriptKeys(String scriptId) => _call(() async {
    final rows = await _rows(
      _app
          .from('script_keys')
          .select('version, project_id, project_key_version, wrapped_key')
          .eq('script_id', scriptId),
    );
    return [
      for (final row in rows)
        CloudScriptKey(
          version: row['version'] as int,
          projectId: row['project_id'] as String,
          projectKeyVersion: row['project_key_version'] as int,
          wrappedKey: row['wrapped_key'] as String,
        ),
    ];
  });

  @override
  Future<Map<String, List<CloudScriptKey>>> scriptKeysOf(
    Iterable<String> scriptIds,
  ) => _call(() async {
    final ids = scriptIds.toSet().toList();
    final byScript = <String, List<CloudScriptKey>>{};
    // A few dozen ids a request keep the query string short.
    for (var start = 0; start < ids.length; start += _idsPerRequest) {
      final rows = await _rows(
        _app
            .from('script_keys')
            .select(
              'script_id, version, project_id, project_key_version, '
              'wrapped_key',
            )
            .inFilter(
              'script_id',
              ids.sublist(start, min(start + _idsPerRequest, ids.length)),
            ),
      );
      for (final row in rows) {
        (byScript[row['script_id'] as String] ??= []).add(
          CloudScriptKey(
            version: row['version'] as int,
            projectId: row['project_id'] as String,
            projectKeyVersion: row['project_key_version'] as int,
            wrappedKey: row['wrapped_key'] as String,
          ),
        );
      }
    }
    return byScript;
  });

  /// How many ids one request of [scriptKeysOf] names.
  static const _idsPerRequest = 50;

  @override
  Future<void> putScriptKey(
    String scriptId,
    int version,
    int projectKeyVersion,
    String wrappedKey, {
    required bool isNew,
  }) => _rpc('put_script_key', {
    'p_script': scriptId,
    'p_version': version,
    'p_project_key_version': projectKeyVersion,
    'p_wrapped': wrappedKey,
    'p_new': isNew,
  });

  // ---- Change log -----------------------------------------------------------

  @override
  Future<void> registerPeer(
    String scriptId, {
    required String peerId,
    required String deviceId,
    String? personPeerId,
  }) => _rpc('register_peer', {
    'p_script': scriptId,
    'p_peer': peerId,
    'p_device': deviceId,
    'p_person_peer': personPeerId,
  });

  @override
  Future<List<CloudPeer>> peers(String scriptId) => _call(() async {
    final rows = await _rows(
      _app
          .from('script_peers')
          .select('peer_id, user_id, device_id, person_peer_id')
          .eq('script_id', scriptId),
    );
    return [
      for (final row in rows)
        CloudPeer(
          peerId: row['peer_id'] as String,
          userId: row['user_id'] as String,
          deviceId: row['device_id'] as String,
          personPeerId: row['person_peer_id'] as String?,
        ),
    ];
  });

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
    final position = await _rpc('commit_batch', {
      'p_script': scriptId,
      'p_batch': batchId,
      'p_peer': peerId,
      'p_framing_version': framingVersion,
      'p_change_version': changeVersion,
      'p_change_count': changeCount,
      'p_payload': base64Encode(payload),
    });
    return (position as num).toInt();
  }

  @override
  Future<List<CommittedBatch>> batchesAfter(
    String scriptId,
    int after, {
    int limit = 200,
  }) => _call(() async {
    final List<Map<String, dynamic>> rows;
    try {
      rows = await _rows(
        _app.rpc(
          'pull_batches',
          params: {'p_script': scriptId, 'p_after': after, 'p_limit': limit},
        ),
      );
    } on PostgrestException catch (error) {
      if (error.code != 'SL411') rethrow;
      return _archivedAfter(scriptId, after, limit);
    }
    return [
      for (final row in rows)
        CommittedBatch(
          position: (row['log_position'] as num).toInt(),
          batchId: row['batch_id'] as String,
          peerId: row['peer_id'] as String,
          framingVersion: (row['framing_version'] as num).toInt(),
          changeVersion: (row['change_version'] as num).toInt(),
          payload: base64Decode(row['payload'] as String),
          byViewer: row['by_viewer'] as bool? ?? false,
        ),
    ];
  });

  /// The batches after [after] from the archive that holds them. A device
  /// reads an archive a page at a time, so the last one read is kept.
  Future<List<CommittedBatch>> _archivedAfter(
    String scriptId,
    int after,
    int limit,
  ) async {
    final rows = await _rows(
      _app.rpc(
        'list_archives',
        params: {'p_script': scriptId, 'p_after': after},
      ),
    );
    if (rows.isEmpty) {
      // Retired since: a newer baseline covers it.
      throw CloudCompacted('The log of $scriptId was compacted past $after');
    }
    final row = rows.first;
    final path = row['object_path'] as String;
    var archive = _archive;
    if (archive == null || archive.path != path) {
      final bytes = await _client.storage.from(_archives).download(path);
      if (bytes.length != (row['byte_size'] as num).toInt() ||
          sha256.convert(bytes).toString() != row['sha256']) {
        throw CloudUnavailable('Archive $path arrived damaged; retry');
      }
      archive = _archive = (path: path, batches: LogArchive.decode(bytes));
    }
    final batches = archive.batches
        .where((b) => b.position > after)
        .take(limit)
        .toList();
    // A short page means the end of the log to the device, so the rest of
    // the page comes from the next archive or the database.
    if (batches.isNotEmpty && batches.length < limit) {
      batches.addAll(
        await batchesAfter(
          scriptId,
          batches.last.position,
          limit: limit - batches.length,
        ),
      );
    }
    return batches;
  }

  ({String path, List<CommittedBatch> batches})? _archive;

  @override
  Future<void> setCheckpoint(
    String scriptId, {
    required String deviceId,
    required int position,
    String? sceneId,
  }) => _rpc('set_checkpoint', {
    'p_script': scriptId,
    'p_device': deviceId,
    'p_position': position,
    'p_scene': sceneId,
  });

  @override
  Future<List<CloudCheckpoint>> checkpoints(String scriptId) => _call(() async {
    final rows = await _rows(
      _app
          .from('device_checkpoints')
          .select('device_id, user_id, position, last_active_at, scene_id')
          .eq('script_id', scriptId),
    );
    return [
      for (final row in rows)
        CloudCheckpoint(
          deviceId: row['device_id'] as String,
          userId: row['user_id'] as String,
          position: (row['position'] as num).toInt(),
          lastActiveAt: DateTime.parse(row['last_active_at'] as String),
          sceneId: row['scene_id'] as String?,
        ),
    ];
  });

  @override
  Future<void> reportActivity(
    String scriptId, {
    required String deviceId,
    String? place,
    bool edited = false,
    bool quick = false,
  }) => _rpc('report_activity', {
    'p_script': scriptId,
    'p_device': deviceId,
    'p_place': place,
    'p_edited': edited,
    'p_quick': quick,
  });

  @override
  Future<void> leaveActivity(
    String scriptId, {
    required String deviceId,
    bool closed = true,
  }) => _rpc('leave_activity', {
    'p_script': scriptId,
    'p_device': deviceId,
    'p_closed': closed,
  });

  @override
  Future<List<CloudActivity>> recentActivity({
    Duration within = const Duration(minutes: 30),
  }) => _call(() async {
    final rows = await _rows(
      _app.rpc(
        'recent_activity',
        params: {'p_minutes': within.inMinutes.clamp(1, 24 * 60)},
      ),
    );
    return [
      for (final row in rows)
        CloudActivity(
          scriptId: row['script_id'] as String,
          deviceId: row['device_id'] as String,
          userId: row['user_id'] as String,
          openAt: DateTime.parse(row['open_at'] as String),
          place: row['place'] as String?,
          writerId: row['peer_id'] as String?,
          byOwner: row['is_owner'] as bool? ?? false,
          editedAt: _time(row['edited_at']),
          quick: row['quick'] as bool? ?? false,
          away: row['away'] as bool? ?? false,
          asOf: _time(row['as_of']),
        ),
    ];
  });

  @override
  Future<CloudBaseline?> currentBaseline(String scriptId) => _call(() async {
    final rows = await _rows(
      _app.rpc('current_baseline', params: {'p_script': scriptId}),
    );
    if (rows.isEmpty) return null;
    final row = rows.single;
    return CloudBaseline(
      snapshotId: row['snapshot_id'] as String,
      coversPosition: (row['covers_position'] as num).toInt(),
      snapshotVersion: (row['snapshot_version'] as num).toInt(),
      byteSize: (row['byte_size'] as num).toInt(),
      sha256: row['sha256'] as String,
      versionVector: switch (row['version_vector']) {
        final String encoded => base64Decode(encoded),
        _ => null,
      },
      resetPosition: (row['reset_position'] as num?)?.toInt() ?? 0,
    );
  });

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
  }) => _call(() async {
    final path = _baselinePath(scriptId, snapshotId);
    // Objects are immutable: an upload retried after a lost reply finds its
    // own object already there.
    try {
      await _client.storage
          .from(_bucket)
          .uploadBinary(
            path,
            snapshot,
            fileOptions: const FileOptions(
              contentType: 'application/octet-stream',
            ),
          );
    } on StorageException catch (error) {
      if (error.statusCode == '409') {
        // Already there.
      } else if (error.statusCode == '403' &&
          await _app.rpc<bool>(
                'may_write_script',
                params: {'p_script': scriptId},
              ) ==
              false) {
        // Storage says only "forbidden"; the server's own check tells a
        // plan that doesn't cover the script from a role that doesn't.
        throw CloudUnpaid(error.message);
      } else {
        rethrow;
      }
    }
    await _app.rpc<void>(
      reset ? 'reset_baseline' : 'register_baseline',
      params: {
        'p_script': scriptId,
        'p_snapshot': snapshotId,
        'p_path': path,
        'p_covers_position': coversPosition,
        'p_version_vector': base64Encode(versionVector),
        'p_snapshot_version': snapshotVersion,
        'p_byte_size': snapshot.length,
        'p_sha256': sha256.convert(snapshot).toString(),
        if (!reset) 'p_expected': expected,
      },
    );
  });

  @override
  Future<Uint8List> downloadBaseline(String scriptId, CloudBaseline baseline) =>
      _call(() async {
        final bytes = await _client.storage
            .from(_bucket)
            .download(_baselinePath(scriptId, baseline.snapshotId));
        if (bytes.length != baseline.byteSize ||
            sha256.convert(bytes).toString() != baseline.sha256) {
          throw CloudUnavailable(
            'Snapshot ${baseline.snapshotId} arrived damaged; retry',
          );
        }
        return bytes;
      });

  @override
  Future<List<String>> retireHistory(
    String scriptId,
    String verified, {
    bool idle = false,
  }) => _call(() async {
    final rows = await _rows(
      _app.rpc(
        'retire_history',
        params: {'p_script': scriptId, 'p_verified': verified, 'p_idle': idle},
      ),
    );
    return [for (final row in rows) row['snapshot_id'] as String];
  });

  @override
  Future<void> removeBaseline(String scriptId, String snapshotId) =>
      _call(() async {
        await discardUpload(scriptId, snapshotId);
        await _app.rpc<void>(
          'forget_baseline',
          params: {'p_script': scriptId, 'p_snapshot': snapshotId},
        );
      });

  @override
  Future<void> discardUpload(String scriptId, String snapshotId) =>
      _call(() async {
        // Removing what is already gone is not an error.
        await _client.storage.from(_bucket).remove([
          _baselinePath(scriptId, snapshotId),
        ]);
      });

  static String _baselinePath(String scriptId, String snapshotId) =>
      '$scriptId/$snapshotId';

  // ---- What was seen ----------------------------------------------------------

  @override
  Future<CloudSeen?> seenRecord(String scriptId) => _call(() async {
    final rows = await _rows(
      _app.rpc('seen_record', params: {'p_script': scriptId}),
    );
    if (rows.isEmpty) return null;
    return CloudSeen(
      base64Decode(rows.single['record'] as String),
      (rows.single['version'] as num).toInt(),
    );
  });

  @override
  Future<int?> putSeen(
    String scriptId,
    Uint8List record, {
    required int over,
  }) async {
    final version = await _rpc('put_seen', {
      'p_script': scriptId,
      'p_record': base64Encode(record),
      'p_version': over,
    });
    return (version as num?)?.toInt();
  }

  // ---- Files ----------------------------------------------------------------

  @override
  Future<void> putFile(String scriptId, String name, Uint8List bytes) =>
      _call(() async {
        try {
          await _client.storage
              .from(_files)
              .uploadBinary(
                _filePath(scriptId, name),
                bytes,
                fileOptions: const FileOptions(
                  contentType: 'application/octet-stream',
                ),
              );
        } on StorageException catch (error) {
          // Names are never reused for other bytes: one already there is
          // this file.
          if (error.statusCode == '409' ||
              error.message.toLowerCase().contains('duplicate') ||
              error.message.toLowerCase().contains('already exists')) {
            return;
          }
          // Storage answers every refused upload alike; the owner's space
          // being past where pictures stop is told apart, so the app can
          // say so rather than retry.
          if (error.statusCode == '403' &&
              await _app.rpc<bool?>(
                    'file_fits',
                    params: {'p_script': scriptId, 'p_bytes': bytes.length},
                  ) ==
                  false) {
            throw const CloudFull('Pictures stop at 90% of the space');
          }
          rethrow;
        }
      });

  @override
  Future<Uint8List?> getFile(String scriptId, String name) => _call(() async {
    try {
      return await _client.storage
          .from(_files)
          .download(_filePath(scriptId, name));
    } on StorageException catch (error) {
      // Storage answers a missing object with 404, or 400 "not found".
      if (error.statusCode == '404' ||
          error.message.toLowerCase().contains('not found')) {
        return null;
      }
      rethrow;
    }
  });

  @override
  Future<void> removeFile(String scriptId, String name) => _call(() async {
    await _client.storage.from(_files).remove([_filePath(scriptId, name)]);
  });

  @override
  Future<List<String>> listFiles(String scriptId, String folder) =>
      _call(() async {
        const page = 1000;
        final names = <String>[];
        for (var offset = 0; ; offset += page) {
          final objects = await _client.storage
              .from(_files)
              .list(
                path: _filePath(scriptId, folder),
                searchOptions: SearchOptions(limit: page, offset: offset),
              );
          // A folder inside the folder is listed with no id.
          names.addAll([
            for (final object in objects)
              if (object.id != null) object.name,
          ]);
          if (objects.length < page) return names;
        }
      });

  static String _filePath(String scriptId, String name) => '$scriptId/$name';

  // ---- Personal files -------------------------------------------------------

  String get _personal => '${appSchema}_personal';

  String _personalPath(String projectId, String name) {
    final me = _client.auth.currentUser?.id;
    if (me == null) throw const CloudAccessDenied('Not signed in');
    return '$me/$projectId/$name';
  }

  @override
  Future<void> putPersonal(String projectId, String name, Uint8List bytes) =>
      _call(() async {
        try {
          await _client.storage
              .from(_personal)
              .uploadBinary(
                _personalPath(projectId, name),
                bytes,
                fileOptions: const FileOptions(
                  contentType: 'application/octet-stream',
                  upsert: true,
                ),
              );
        } on StorageException catch (error) {
          // As for pictures: a refused upload is told apart when it is the
          // account's space that is full.
          if (error.statusCode == '403' &&
              await _app.rpc<bool?>(
                    'personal_fits',
                    params: {
                      'p_name': _personalPath(projectId, name),
                      'p_bytes': bytes.length,
                    },
                  ) ==
                  false) {
            throw const CloudFull('Pictures stop at 90% of the space');
          }
          rethrow;
        }
      });

  @override
  Future<Uint8List?> getPersonal(String projectId, String name) =>
      _call(() async {
        try {
          return await _client.storage
              .from(_personal)
              .download(_personalPath(projectId, name));
        } on StorageException catch (error) {
          if (error.statusCode == '404' ||
              error.message.toLowerCase().contains('not found')) {
            return null;
          }
          rethrow;
        }
      });

  @override
  Future<void> removePersonal(String projectId, String name) => _call(() async {
    await _client.storage.from(_personal).remove([
      _personalPath(projectId, name),
    ]);
  });

  @override
  Future<List<String>> listPersonal(String projectId, String folder) =>
      _call(() async {
        const page = 1000;
        final names = <String>[];
        for (var offset = 0; ; offset += page) {
          final objects = await _client.storage
              .from(_personal)
              .list(
                path: _personalPath(projectId, folder),
                searchOptions: SearchOptions(limit: page, offset: offset),
              );
          names.addAll([
            for (final object in objects)
              if (object.id != null) object.name,
          ]);
          if (objects.length < page) return names;
        }
      });

  // ---- Problem reports ------------------------------------------------------

  @override
  Future<void> sendProblemReport(
    ReportingDevice device,
    ProblemReport report,
  ) => _rpc('send_problem_report', {
    'p_device': device.deviceId,
    'p_kind': report.kind.wire,
    'p_app_version': device.appVersion,
    'p_platform': device.platform.name,
    'p_os': device.os,
    'p_script': report.scriptId,
    'p_message': report.message,
    'p_detail': report.detail,
  });

  @override
  Future<void> sendSyncLog(
    ReportingDevice device, {
    required int termsVersion,
    required List<SyncLogLine> lines,
  }) => _rpc('send_sync_log', {
    'p_device': device.deviceId,
    'p_terms': termsVersion,
    'p_app_version': device.appVersion,
    'p_platform': device.platform.name,
    'p_lines': [for (final line in lines) line.toJson()],
  });

  // ---- Relay ----------------------------------------------------------------

  @override
  Future<DeviceRegistration> registerRelay(
    String deviceId,
    DevicePlatform platform, {
    String? appVersion,
  }) => _call(() async {
    final answer =
        await _identity.rpc<Object?>(
              'register_device',
              params: {
                'p_device': deviceId,
                'p_platform': platform.name,
                'p_app_version': ?appVersion,
              },
            )
            as Map<String, dynamic>;
    return DeviceRegistration(
      number: answer['number'] as int,
      revived: answer['revived'] as bool? ?? false,
    );
  });

  @override
  Future<void> requestRelayKey(
    String app,
    String deviceId,
    String publicKey, {
    required String commitment,
    String name = '',
  }) => _rpc('request_relay_key', {
    'p_app': app,
    'p_device': deviceId,
    'p_public_key': publicKey,
    'p_commitment': commitment,
    'p_name': name,
  });

  @override
  Future<void> offerRelayNonce(
    String app,
    String deviceId,
    String publicKey,
    String nonce,
    String accountKey,
  ) => _rpc('offer_relay_nonce', {
    'p_app': app,
    'p_device': deviceId,
    'p_public_key': publicKey,
    'p_nonce': nonce,
    'p_account_key': accountKey,
  });

  @override
  Future<void> revealRelayNonce(
    String app,
    String deviceId,
    String publicKey,
    String approverNonce,
    String nonce,
  ) => _rpc('reveal_relay_nonce', {
    'p_app': app,
    'p_device': deviceId,
    'p_public_key': publicKey,
    'p_approver_nonce': approverNonce,
    'p_nonce': nonce,
  });

  @override
  Future<List<RelayPairing>> relayPairings(String app) => _call(() async {
    final rows = await _rows(
      _identity.rpc('my_relay_pairings', params: {'p_app': app}),
    );
    return [
      for (final row in rows)
        RelayPairing(
          deviceId: row['device_id'] as String,
          publicKey: row['public_key'] as String,
          commitment: row['commitment'] as String,
          name: row['name'] as String,
          requestedAt: DateTime.parse(row['requested_at'] as String),
          accountKey: row['account_key'] as String?,
          approverNonce: row['approver_nonce'] as String?,
          deviceNonce: row['device_nonce'] as String?,
          sealedKey: row['sealed_key'] as String?,
        ),
    ];
  });

  @override
  Future<void> answerRelayKey(
    String app,
    String deviceId,
    String publicKey,
    String sealedKey,
  ) => _rpc('answer_relay_key', {
    'p_app': app,
    'p_device': deviceId,
    'p_public_key': publicKey,
    'p_sealed': sealedKey,
  });

  @override
  Future<void> clearRelayKey(String app, String deviceId) =>
      _rpc('clear_relay_key', {'p_app': app, 'p_device': deviceId});

  @override
  Future<RelayChannel> joinRelay(String app, {required String deviceId}) async {
    final account = _client.auth.currentUser;
    if (account == null) throw const CloudAccessDenied('Not signed in');
    final channel = _SupabaseRelayChannel(
      _client.channel(
        'relay:$app:${account.id}',
        opts: RealtimeChannelConfig(private: true, key: deviceId),
      ),
      deviceId,
    );
    await channel.subscribe();
    return channel;
  }

  // ---- Billing --------------------------------------------------------------

  @override
  Future<SyncSubscription> syncSubscription(String app) async {
    final rows = await _rows(_rpc('my_plan', {'p_app': app}));
    if (rows.isEmpty) throw const CloudAccessDenied('Not signed in');
    final row = rows.single;
    final until = row['active_until'] as String?;
    return SyncSubscription(
      required: row['required'] as bool,
      allowed: row['allowed'] as bool,
      status: switch (row['status']) {
        'active' => SubscriptionStatus.active,
        'ended' => SubscriptionStatus.ended,
        _ => null,
      },
      activeUntil: until == null ? null : DateTime.parse(until),
      granted: row['source'] == 'granted',
      plan: SyncPlan.ofKey(row['plan'] as String?),
      trial: row['trial'] as bool? ?? false,
      collabRequired: row['collab_required'] as bool? ?? false,
      collab: row['collab'] as bool? ?? true,
      store: PlanStore.ofKey(row['source'] as String?),
    );
  }

  @override
  @Deprecated('Use checkoutPlan')
  Future<Uri> checkout(String app, {Uri? returnUrl}) async =>
      (await checkoutPlan(SyncPlan.sync, returnUrl: returnUrl)) ??
      (throw const CloudInvalid('This account already has a plan'));

  @override
  Future<Uri?> checkoutPlan(SyncPlan plan, {Uri? returnUrl}) async {
    final url = await _billing({
      'action': 'checkout',
      'plan': plan.key,
      'returnUrl': ?returnUrl?.toString(),
    });
    return url == null ? null : Uri.parse(url as String);
  }

  @override
  Future<Uri?> buySpace(int units, {Uri? returnUrl}) async {
    final url = await _billing({
      'action': 'space',
      'units': units,
      'returnUrl': ?returnUrl?.toString(),
    });
    return url == null ? null : Uri.parse(url as String);
  }

  @override
  Future<List<PaidPlan>> paidPlans() async {
    final rows = await _rows(_rpc('my_paid_plans', {}));
    return [
      for (final row in rows)
        if (SyncPlan.ofKey(row['plan'] as String?) case final plan?)
          PaidPlan(
            plan: plan,
            activeUntil: switch (row['active_until']) {
              final String until => DateTime.parse(until),
              _ => null,
            },
            trial: row['trial'] as bool? ?? false,
          ),
    ];
  }

  @override
  Future<Uri?> subscriptionPortal({Uri? returnUrl}) async {
    final url = await _billing({
      'action': 'portal',
      'returnUrl': ?returnUrl?.toString(),
    });
    return url == null ? null : Uri.parse(url as String);
  }

  @override
  Future<void> refreshSubscription() => _billing({'action': 'refresh'});

  @override
  Future<StorePurchaseResult> saveStorePurchase(StorePurchase purchase) =>
      _call(() async {
        try {
          await _client.functions.invoke(
            'store-purchase',
            body: {
              'store': purchase.store.key,
              'appId': purchase.appId,
              switch (purchase.store) {
                PlanStore.googlePlay => 'token',
                PlanStore.appStore => 'transactionId',
              }: purchase.id,
            },
          );
          return StorePurchaseResult.saved;
        } on FunctionException catch (error) {
          return switch (error.status) {
            409 => StorePurchaseResult.taken,
            404 || 400 => StorePurchaseResult.unknown,
            401 || 403 => throw CloudAccessDenied('${error.details}'),
            _ => throw CloudUnavailable('${error.details}'),
          };
        }
      });

  @override
  Future<List<StorePlan>> storePlans() async {
    final rows = await _rows(_rpc('my_store_plans', {}));
    return [
      for (final row in rows)
        if ((
              SyncPlan.ofKey(row['plan'] as String?),
              PlanStore.ofKey(row['store'] as String?),
            )
            case (final plan?, final store?))
          StorePlan(
            plan: plan,
            store: store,
            appId: row['app_id'] as String,
            productId: row['product_id'] as String,
            activeUntil: switch (row['active_until']) {
              final String until => DateTime.parse(until),
              _ => null,
            },
            autoRenews: row['auto_renews'] as bool? ?? true,
            trial: row['trial'] as bool? ?? false,
          ),
    ];
  }

  /// Calls the billing function; its answer's `url`, or null for a 404
  /// (nothing bought) and a 409 (the plan the account already has).
  Future<Object?> _billing(Map<String, Object?> body) => _call(() async {
    try {
      final response = await _client.functions.invoke('billing', body: body);
      return (response.data as Map<String, dynamic>?)?['url'];
    } on FunctionException catch (error) {
      if (error.status == 404 || error.status == 409) return null;
      throw switch (error.status) {
        401 || 403 => CloudAccessDenied('${error.details}'),
        400 => CloudInvalid('${error.details}'),
        _ => CloudUnavailable('${error.details}'),
      };
    }
  });

  // ---- Storage space ---------------------------------------------------------

  @override
  Future<bool> accountDeleted(String accountId) async =>
      await _rpc('account_deleted', {'p_user': accountId}) == true;

  @override
  Future<int> minimumBuild() async {
    final build = await _rpc('minimum_build', {'p_app': appSchema});
    return (build as num?)?.toInt() ?? 0;
  }

  @override
  Future<CloudStorageUse> storageUse() => _call(() async {
    List<dynamic> rows;
    try {
      rows = await _identity.rpc<List<dynamic>>('my_space');
    } on PostgrestException catch (error) {
      // A server from before plans had their own space: the app's
      // my_storage still says what is used.
      if (error.code != 'PGRST202') rethrow;
      return _oldStorageUse();
    }
    final row = rows.isEmpty
        ? const <String, Object?>{}
        : rows.first as Map<String, Object?>;
    int read(String key) => (row[key] as num?)?.toInt() ?? 0;
    return CloudStorageUse(
      activeBytes: read('active_bytes'),
      activeQuota: _activeQuota,
      usedBytes: read('used_bytes'),
      quota: read('quota'),
      pictureLimit: read('picture_limit'),
      textBytes: read('text_bytes'),
      fileBytes: read('file_bytes'),
      extraUnits: read('extra_units'),
      keptUntil: switch (row['kept_until']) {
        final String until => DateTime.parse(until),
        _ => null,
      },
    );
  });

  /// Where idle logs start going to the archive sooner
  /// (identity.active_quota()); no longer a limit anyone meets.
  static const _activeQuota = 100 * 1024 * 1024;

  Future<CloudStorageUse> _oldStorageUse() async {
    final rows = await _rpc('my_storage', const {}) as List;
    final row = rows.isEmpty
        ? const <String, Object?>{}
        : rows.first as Map<String, Object?>;
    int read(String key) => (row[key] as num?)?.toInt() ?? 0;
    return CloudStorageUse(
      activeBytes: read('log_used'),
      activeQuota: read('log_quota'),
      usedBytes: read('used'),
      quota: read('quota'),
    );
  }

  @override
  Future<List<CloudScriptSize>> largestScripts({int limit = 20}) async {
    final rows = await _rows(_rpc('my_script_sizes', {'p_limit': limit}));
    return [
      for (final row in rows)
        CloudScriptSize(
          scriptId: row['script_id'] as String,
          bytes: (row['bytes'] as num?)?.toInt() ?? 0,
        ),
    ];
  }

  @override
  Future<void> requestArchive(String scriptId) =>
      _rpc('request_archive', {'p_id': scriptId});

  // ---- Plumbing -------------------------------------------------------------

  Future<Object?> _rpc(String function, Map<String, Object?> params) => _call(
    () async => await (_identityFunctions.contains(function) ? _identity : _app)
        .rpc(function, params: params),
  );

  /// The account's tables and functions, shared by every app.
  SupabaseQuerySchema get _identity => _client.schema('identity');

  /// This app's own tables and functions.
  SupabaseQuerySchema get _app => _client.schema(appSchema);

  /// The Storage buckets of this app's baselines and archived logs. Slugger's
  /// came first and have no prefix; every later app's are named after its
  /// schema, so each app's cleanup sees only its own objects.
  String get _bucket =>
      appSchema == 'slugger' ? 'snapshots' : '${appSchema}_snapshots';
  String get _archives =>
      appSchema == 'slugger' ? 'archives' : '${appSchema}_archives';

  /// The bucket of the files kept beside scripts (HonyakuAI's pictures).
  String get _files => '${appSchema}_files';

  /// The functions of the shared account schema; every other function is
  /// the app's. Keys are each app's own, so their functions are the app's:
  /// a device approved for one app gets nothing that opens another's.
  static const _identityFunctions = {
    'account_deleted',
    'answer_relay_key',
    'clear_relay_key',
    'minimum_build',
    'my_display_name',
    'my_paid_plans',
    'my_plan',
    'my_space',
    'my_relay_pairings',
    'my_store_plans',
    'my_sync',
    'offer_relay_nonce',
    'remove_device',
    'request_relay_key',
    'require_user',
    'reveal_relay_nonce',
    'session_removed',
    'set_display_name',
    'user_id_for_email',
  };

  static Future<List<Map<String, dynamic>>> _rows(Future<Object?> query) async {
    final result = await query;
    return [for (final row in result as List) row as Map<String, dynamic>];
  }

  static CloudRole? _role(Object? name) =>
      name == null ? null : CloudRole.parse(name as String);

  static DateTime? _time(Object? value) =>
      value == null ? null : DateTime.parse(value as String);

  /// Runs [body], turning what Supabase and the network throw into
  /// [CloudException]s.
  // ---- Live ------------------------------------------------------------------

  @override
  Future<LiveChannel> join(String scriptId, {required String deviceId}) async {
    final channel = _SupabaseLiveChannel(
      _client.channel(
        'script:$scriptId',
        opts: RealtimeChannelConfig(private: true, key: deviceId),
      ),
      deviceId,
    );
    await channel.subscribe();
    return channel;
  }

  @override
  Future<LiveChannel> joinProject(
    String projectId, {
    required String deviceId,
  }) async {
    final channel = _SupabaseLiveChannel(
      _client.channel(
        'project:$projectId',
        opts: RealtimeChannelConfig(private: true, key: deviceId),
      ),
      deviceId,
    );
    await channel.subscribe();
    return channel;
  }

  static Future<T> _call<T>(Future<T> Function() body) async {
    try {
      return await body();
    } on CloudException {
      rethrow;
    } on PostgrestException catch (error) {
      throw _fromPostgrest(error);
    } on StorageException catch (error) {
      final status = int.tryParse(error.statusCode ?? '');
      throw switch (status) {
        401 || 403 => CloudAccessDenied(error.message),
        404 => CloudNotFound(error.message),
        429 => CloudBusy(error.message),
        null || 408 || >= 500 => CloudUnavailable(error.message),
        _ => CloudInvalid(error.message),
      };
    } on AuthException catch (error) {
      final status = int.tryParse(error.statusCode ?? '');
      if (status == null || status >= 500) {
        throw CloudUnavailable(error.message);
      }
      throw CloudAccessDenied(error.message);
    } on IOException catch (error) {
      throw CloudUnavailable(error.toString());
    } on ClientException catch (error) {
      throw CloudUnavailable(error.message);
    } on TimeoutException catch (error) {
      throw CloudUnavailable(error.message ?? 'Timed out');
    }
  }

  /// The SQLSTATEs the database functions raise (see the migration's
  /// header), PostgREST's own for a missing session, and what passes by
  /// itself: the database out of reach or out of connections, a deadlock, a
  /// lock or a query that took too long. So does an expired session, which
  /// is renewed; read as access lost, it would end a script's syncing.
  static CloudException _fromPostgrest(PostgrestException error) =>
      switch (error.code) {
        '42501' || 'PGRST301' || 'PGRST302' => CloudAccessDenied(error.message),
        'PGRST000' ||
        'PGRST001' ||
        'PGRST002' ||
        'PGRST003' ||
        'PGRST303' ||
        '40001' ||
        '40P01' ||
        '53300' ||
        '55P03' ||
        '57014' ||
        '408' => CloudUnavailable(error.message),
        'SL410' => CloudGone(error.message),
        'SL409' => CloudConflict(error.message),
        'SL412' => CloudCompacted(error.message),
        'SL429' || '429' => CloudBusy(error.message),
        'SL507' => CloudFull(error.message),
        'SL402' => CloudUnpaid(error.message),
        'SL413' => CloudInvalid(error.message),
        'P0002' => CloudNotFound(error.message),
        '22023' || '22P02' || '23514' => CloudInvalid(error.message),
        _ =>
          (int.tryParse(error.code ?? '') ?? 0) >= 500
              ? CloudUnavailable(error.message)
              : CloudInvalid('${error.code}: ${error.message}'),
      };
}
