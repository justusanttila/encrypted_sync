# Contributing to encrypted_sync

Thanks for helping. This is a small project run by one developer, so a
focused change with a clear reason is the easiest to take in.

## Before you start

Open an issue in this repository for bugs and ideas. For anything bigger
than a small fix, open one before you start, so we can agree on the
approach before you spend time on it.

## Building

A Flutter package: end-to-end encrypted sync over Supabase for the
Anttila.dev apps. The README says what each folder holds.

## Checks

```sh
dart format lib test
flutter analyze
flutter test -j $(nproc)
```

Never change a stored format silently (the `slugger/...` labels in the
crypto, keychain slot names, framing and version numbers): a new format
gets a new version and the old one stays readable. After changing
`lib/cloud/`, run Slugger's `flutter test test_supabase` against a local
[`anttila_supabase`](https://github.com/justusanttila/anttila_supabase)
stack.

## Writing the change

- Match the surrounding code. Comments are plain prose about what happens
  and why, not a restatement of the code.
- A behaviour fix comes with a test that fails without it.
- Keep a pull request to one topic. The commit subject says the visible
  change; the body says the cause.
- Pull requests run CI (format, analyze, tests).

## License

By contributing you agree that your contribution is licensed under this
repository's license, FSL-1.1-MIT ([LICENSE.md](LICENSE.md)). Please sign off your commits
(`git commit -s`) to certify the
[Developer Certificate of Origin](https://developercertificate.org/).

## Security

Please don't report security problems in public issues; see
[SECURITY.md](SECURITY.md).
