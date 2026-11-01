# encrypted_sync

A Flutter package: end-to-end encrypted device sync over Supabase, shared by
Anttila.dev apps (slugger first, ChapterAI next). See README.md for what each
folder holds.

## Checks

- `dart format lib test` and `flutter analyze` (must say "No issues found!")
  before every commit. CI fails on unformatted code.
- `flutter test -j $(nproc)` runs the tests; they need no network or
  Supabase stack.
- A change here can break its apps. Before pushing, run the affected tests of
  slugger (`../slugger`, with `../packages/encrypted_sync` linked to this
  checkout), and its Supabase checks after changing `lib/cloud/`
  (`flutter test test_supabase` in slugger against the local stack of
  `../anttila_supabase`, which has the server; see both CLAUDE.md files).

## Rules

- Never change a stored format silently: the `slugger/...` labels in the
  crypto, keychain slot names, framing and version numbers. A new format gets
  a new version, and the old one stays readable.
- No server code may read content. Everything an app syncs is sealed on the
  device before it reaches `lib/cloud/`.
- Match the surrounding code. Doc comments are plain prose about what happens
  and why, not a restatement of the code.
