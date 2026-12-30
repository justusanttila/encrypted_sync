# Security

`encrypted_sync` syncs an app's data between devices through the Anttila.dev
account's cloud (Supabase). What the user makes is encrypted on their devices
before it is synced, and only they and the people they share a project with
hold the keys. The cloud stores what it can't read, and so does anyone who
breaks into it or is handed a copy of it.

The devices don't take the cloud's word for who holds a key. A key is
accepted only when it is sealed by someone allowed to give it: a project's
owner, or another device of the same account. What a cloud that lies still
can do is listed under [A cloud that lies](#a-cloud-that-lies), and it comes
down to two things: public keys nobody has checked, and stopping or delaying
sync.

This page says what is covered, what isn't, and how it works, so it can be
checked rather than taken on trust. The code is in [`lib/crypto/`](lib/crypto/)
and [`lib/account/account_keys.dart`](lib/account/account_keys.dart).

Its names come from Slugger, the screenwriting app it began in: a **project**
holds **scripts**, and can be shared. Other apps map their own data onto them:
in ChapterAI a library is a project and each story a script. "You" below is an
app's user.

**Status:** the encryption has not been independently reviewed yet. It is
the work of one developer, much of it written with an AI assistant and
reviewed by the developer. An internal review in October 2026 found that
devices accepted keys from whoever the cloud said sent them. That was
fixed, as described below. Reviews and reports are very welcome.

## Reporting a problem

Please report security problems privately, not in a public issue: use
**Report a vulnerability** on this repository's Security tab, or write to
[support@anttila.dev](mailto:support@anttila.dev). Say what you found, how
to reproduce it and which commit you looked at. Only the latest commit on the
default branch gets fixes.

## What is encrypted

Before anything leaves a device, the package encrypts:

- the content itself: every change sent to the cloud, every saved full copy
  (baseline), and the live edits and cursor positions that pass between people
  writing at the same time;
- files kept beside a script, such as pictures;
- project and script titles;
- where in a script each person is, and what they have seen of it;
- an account's personal files, such as its chats with an app's assistant,
  under a key the people it shares with don't have;
- requests to the user's own relay (another device that runs an AI model) and
  its replies;
- the keys themselves, which the cloud only stores sealed or wrapped.

## What the cloud can still see

Encryption hides what you write, not that you write. The cloud sees:

- your email address and display name, your plan, and who shares a project
  with whom, in which role;
- the number and size of the changes, saved copies and files, the files'
  names (which apps should make so that they say nothing of the content), and
  when each person sends them;
- which script a device has open, and who is live in it;
- ids and positions that order the changes, and for each saved copy which
  devices had written how much;
- the account's devices, and when each was last seen.

Sizes and timing say roughly how much was written and when, not what.

## The database's access rules

Because the content is encrypted, the server's access rules (Postgres
row-level security and checked functions) are not what keeps content private
from the cloud. They still matter between users: they keep one person from
reading another's metadata, from deleting or damaging another's changes, and
from listing themselves in a project. A mistake in them could expose metadata,
lose data or stop sync. It could not let anyone read a script.

## A cloud that lies

Suppose the cloud is run against you, or someone has taken it over and
changes what it stores and answers. This is what the devices do about it.

It **can't**:

- read anything encrypted, or change it without the change being refused;
- give itself a project key: a member takes a key only when it is sealed
  by the project's owner (or by their own account), so a key it makes up,
  or a new version it claims, is passed over;
- get a key by listing an account of its own as a member: the owner's
  device gives keys only to members it certified when you shared;
- keep a removed member in: the owner's device remembers the removal and
  makes a new key they never get, even if the cloud still lists them;
- give a device of yours an account key of its own, whether as a
  "replaced" key or as the answer to an approval the codes weren't
  compared for;
- hide a newer key to make devices go back to an older one that a removed
  member still has: a device that has seen a newer version writes under
  none older.

It **can**:

- **hand out a false public key the first time.** Everyone's public key
  comes from the cloud. Each device remembers the key it first sees for
  each person, and refuses a different one later (see
  [Checking who you share with](#checking-who-you-share-with)). So a swap
  has to happen before your device ever saw the real key: a cloud that
  gives you its own key in place of a collaborator's when you first share
  gets that project's key. The same applies to the owner's key a new
  member is given. Comparing security codes once catches this.
- **stop, delay or drop sync**, or show you an older state of a project
  your device hasn't seen past. Encryption can't make a server answer.
- **take whom it listed at the upgrade.** Projects shared before this
  design had no certificates. The owner's first device to update certifies
  the members listed at that moment, once. A member the cloud had slipped
  in by then would stay.
- **reorder or withhold changes between people.** Each change is bound to
  its script, id, device and position, but a member with the key could
  write a change that claims another member's device.

## How it works

The app handles every key; nobody types or sees one apart from the recovery
code.

### Keys

- **Account key:** an X25519 key pair per account. The private key stays in
  the device's keychain (`flutter_secure_storage`). On macOS all of the
  app's keys share one login keychain item, so an update of a build without
  an Apple developer signature asks for the keychain password once rather
  than once per key. The cloud stores the public key, and a copy of the
  private key wrapped under the recovery code.
- **Recovery code:** twelve characters (60 random bits), shown once as a
  sheet to save or print. It wraps the account key with a key derived by
  Argon2id (19 MiB, 2 passes, 1 lane, 16-byte random salt;
  [`recovery_code.dart`](lib/crypto/recovery_code.dart)). The settings
  travel with the wrapped key, and the app refuses settings outside fixed
  limits, so a forged blob can't make a device run for hours. The recovery
  code is not the password: a password reset signs you in, and opens no keys.
- **Project key:** a random 256-bit key per project, in versions. The
  owner's device makes each version and seals it to every certified member.
- **Script key:** a random 256-bit key per script (or note), in versions,
  wrapped under a project key version. It encrypts the script's changes,
  saved copies, title and places.
- **Personal key and relay key:** both derived from the app's account key, so
  every approved device has them without storing anything
  ([`personal_key.dart`](lib/crypto/personal_key.dart),
  [`relay_key.dart`](lib/crypto/relay_key.dart)). A paired relay is given the
  relay key and nothing else. Replacing the account key replaces both.

Each app has an account key of its own under the one account, so one app's
keys don't open another's data.

### Encryption

- **Content** ([`content_cipher.dart`](lib/crypto/content_cipher.dart)):
  XChaCha20-Poly1305 with a random 24-byte nonce per message, from Dart's
  [`cryptography`](https://pub.dev/packages/cryptography) package. Random
  nonces this long don't repeat in practice, so any number of devices can
  write under one key without coordinating.
- **Binding:** each change and saved copy is authenticated together with
  where it belongs: the script, its own id, the device that wrote it, its
  position and the format versions. The cloud can't move one to another
  script, replay it under another id or swap two without the devices
  refusing it. A change that doesn't open is not applied.
- **Sealing** ([`sealing.dart`](lib/crypto/sealing.dart)): a key is sealed
  from one account key to another (`SEAL2:`). An ephemeral X25519 key pair
  is agreed with the recipient's key, the sender's account key is agreed
  with it as well, and HKDF-SHA256 derives the key from both, with the
  sender's, the ephemeral and the recipient's public keys bound in. The
  sealed key names its sender, and the recipient says whose seal it
  accepts. Only the sender's private key could have made a seal that
  opens, so the cloud can't seal a key and claim someone else sent it.
- **No plain fallback:** the server refuses unencrypted changes for a script
  that has a key, and a device without the key reports "Locked on this
  device" rather than sending anything unencrypted.

### Sharing

- **Giving the key:** the owner's device seals each project key version to
  the members. If the invitee has no key yet, the owner's device does it
  the next time it is open. A member takes a copy only if it is sealed by
  the owner's current account key or by their own account. Members don't
  hand keys to each other. When the owner replaces their account key, the
  owner's device seals the copies again.
- **Certificates:** sharing makes a certificate for the new member: an
  HMAC under a key derived from the owner's account key, over the project,
  the member and the key version they may hold. The cloud stores it on the
  member's row but can't make or check one. The owner's device gives keys
  only to members with a valid certificate. It passes over anyone the
  cloud lists without one.
- **Removing a member:** the owner's device records the removal and makes
  a new project key version for those who stay, certifying them for it
  first. It keeps the record until that version exists, even if the cloud
  ignores the removal or brings the member back. Each script gets a new
  key the next time someone writes in it.
- **Newest version:** each device remembers the newest project key version
  it has opened or made, and doesn't write under an older one.

### Adding a device

A new device signs in and then asks to be let in. Either an existing device
approves it, or the recovery code unlocks it.

- **Approval:** both devices show a six-digit code to compare before
  Approve ([`approval_code.dart`](lib/crypto/approval_code.dart)). It is a
  commit-then-reveal: the new device commits to its public key and a random
  value, the reviewing device then offers a random value of its own, and the
  new device reveals its value. Both show digits of a hash of the account
  public key, the new device's key and both values. A cloud that slipped in
  a key of its own, on either side, would have to commit before seeing the
  reviewer's value, so it matches the code by chance one time in a
  million, and each try needs a new review. The new device remembers the
  account key the code was shown for. It accepts the answer only if it is
  sealed by that key and unlocks to it, and only if the codes were shown.
- **Removing a device** ends its session at once, so it reads nothing more;
  at its next sync it forgets its keys. For a device that is lost or in the
  wrong hands, "Remove and replace keys" makes a new account key and recovery
  code, and the projects get new key versions. The other devices only receive
  the new key if they hold a certificate made with the old account key, so
  the cloud can't add a device of its own. The new key is sealed by the old
  one, and a device accepts it only on that seal, so the cloud can't hand
  over a key of its own. A device that finds a different account key in the
  cloud and can't open a replacement keeps its own key and asks to be
  unlocked again.

### Upgrading from the first design

Before October 2026, sealed keys didn't name their sender (`SEAL1:`) and
members had no certificates. The owner's devices that held the account key
before updating open their own projects' old copies once. They certify the
members listed at that moment and seal every copy again. After that, no
device opens an old copy. Until the owner's device has done this, members
see the project as "Locked". Devices set up after the update never open
old copies, so if none of the owner's earlier devices is left, the project's
old copies stay locked in the cloud. Each device's own copy of the scripts
is unaffected and can be exported.

### Checking who you share with

Every account has a security code: 24 digits from a SHA-256 hash of its
public key (about 80 bits). An app shows each member's code as the
cloud gave it, and your own in its settings. Compare the two over another channel, such as in person or on a call. If they match,
the cloud handed out the right key. Members can check the owner's code the
same way.

Each device remembers the key it first saw for each person it shares with.
If the cloud later gives a different one, the app is told that
person has a new security code. This happens when they replace their keys after
losing a device, and would happen if the cloud swapped in a key of its own.
Until you accept the new code, after comparing it with them, your device
seals nothing new to that key. A member's device also takes no new project
key sealed by it. Each device keeps its own record, so a device added
later starts from what the cloud gives it then.

## Checking the code

`flutter test` runs the tests, which need no network. `test/crypto_test.dart`
covers the ciphers, sealing and codes, and `test/keyring_test.dart` the keys:
who may give one and who is refused. `lib/testing/` has the in-memory cloud
they run against.
