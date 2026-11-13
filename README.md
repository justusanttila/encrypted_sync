# encrypted_sync

End-to-end encrypted device sync over Supabase for Anttila.dev apps: accounts,
device keys and approval, recovery codes, and the encrypted change log. The
server only ever holds ciphertext and wrapped keys.

The code was moved here from [slugger](https://github.com/justusanttila/slugger),
which is its first user. Slugger's `docs/plan-sync.md` still holds the design
and the reasoning behind it (Phases 5A to 5H).

## What is here

| Folder | What it does |
| --- | --- |
| `lib/crypto/` | XChaCha20-Poly1305 content cipher, X25519 sealing, fingerprints, Argon2id recovery codes, approval codes, the device keychain (`KeyVault`), the keyring, and the encrypting wrappers around the cloud (`encrypted_cloud.dart`) |
| `lib/cloud/` | The cloud interfaces (`cloud_services.dart`, `cloud_types.dart`), the Supabase adapter and its Realtime channels, and the log archive format |
| `lib/relay/` | The relay: pairing a relay with an app by comparing codes (`RelayApproval` on the app, `RelayEnrollment` on the relay), requests and replies sealed with the app's relay key over its channel (`RelayClient`, `RelayServer`), and the app's way to its relays, which joins the channel when needed and picks a relay (`RelayAccess`) |
| `lib/account/` | `AccountKeys`: the signed-in account's keys as an app's screens see them (locked, waiting for approval, recovery code to save, devices) |
| `lib/testing/` | An in-memory cloud (`FakeCloud`), key server (`FakeKeyServer`, `FakeKeyVault`), relay (`FakeRelayServer`) and the old sealing format (`sealLegacy`) for apps' tests |

## Using it

Apps depend on it by path, beside the other packages:

```yaml
dependencies:
  encrypted_sync:
    path: ../packages/encrypted_sync
```

and import the files they need, such as
`package:encrypted_sync/crypto/keyring.dart`.

## Not yet generic

This first version is slugger's code as it was, so its names still speak of
projects and scripts. The Supabase migrations and Edge Functions it talks to
are in [anttila_supabase](https://github.com/justusanttila/anttila_supabase).
The next steps (see the ChapterAI sync plan) give each app its own keys under
one account, move the shared account tables here, and add a log engine that
apps plug their own change format into.

The `slugger/...` labels inside the crypto (key derivation info, keychain slot
names, the keychain's account name) are part of the stored format. Changing
them would make every existing key and sealed blob unreadable, so they stay as
they are even for other apps.

## License

Source available under the [Functional Source License, Version 1.1, MIT Future License](LICENSE.md) (FSL-1.1-MIT). You may read, run and change the code for any purpose except offering a competing product or service. Each version becomes MIT licensed two years after it was published.
