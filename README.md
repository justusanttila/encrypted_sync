# encrypted_sync

End-to-end encrypted device sync over Supabase for Anttila.dev apps: accounts,
device keys and approval, recovery codes, and the encrypted change log. The
server only ever holds ciphertext and wrapped keys.

It is the client. The server it talks to (the Supabase migrations and Edge
Functions) is [anttila_supabase](https://github.com/justusanttila/anttila_supabase).

## What is here

| Folder | What it does |
| --- | --- |
| `lib/crypto/` | XChaCha20-Poly1305 content cipher, X25519 sealing, fingerprints, Argon2id recovery codes, approval codes, the device keychain (`KeyVault`), the keyring, and the encrypting wrappers around the cloud (`encrypted_cloud.dart`) |
| `lib/cloud/` | The cloud interfaces (`cloud_services.dart`, `cloud_types.dart`), the Supabase adapter and its Realtime channels, files kept beside a script (`CloudFileStore`, the `<app>_files` bucket), the log archive format, and `TimeLimitClient`, which an app gives `Supabase.initialize` so a connection that died while a phone slept fails instead of holding sync |
| `lib/relay/` | The relay: pairing a relay with an app by comparing codes (`RelayApproval` on the app, `RelayEnrollment` on the relay), requests and replies sealed with the app's relay key over its channel (`RelayClient`, `RelayServer`), and the app's way to its relays, which joins the channel when needed and picks a relay (`RelayAccess`) |
| `lib/billing/` | `StoreCheckout`: buying a plan in Google Play or the App Store, for apps installed from them. The purchase carries the account's id; the server looks it up in the store (`CloudBilling.saveStorePurchase`) before it is finished there |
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

## Names and stored formats

The code began in Slugger, a screenwriting app, so its names speak of
projects and scripts. Another app maps its own data onto them: ChapterAI
keeps a library as a project and each story as a script. Each app has its own
keys under the one account (`Keyring(app:)`, `appVault(app)`) and its own
schema and buckets on the server.

The `slugger/...` labels inside the crypto (key derivation info, keychain slot
names, the keychain's account name) are part of the stored format. Changing
them would make every existing key and sealed blob unreadable, so they stay as
they are even for other apps.

## License

Source available under the [Functional Source License, Version 1.1, MIT Future License](LICENSE.md) (FSL-1.1-MIT). You may read, run and change the code for any purpose except offering a competing product or service. Each version becomes MIT licensed two years after it was published.
