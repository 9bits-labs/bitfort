# Changelog

The changes to the `bitfort` binary in each release. A release candidate (`-rc.N`) is a test
build that comes before a stable release. The release workflow copies the section for a version
into that version's GitHub release notes.

## 0.1.0 - 2026-12-17

The first stable release. It holds every change in the release candidates below, and
`brew install 9bits-labs/tap/bitfort` installs it. The commands are the same as in 0.1.0-rc.5.

## 0.1.0-rc.5 - 2026-12-17

- The macOS binaries are signed with the 9bits LLC Developer ID and notarized by Apple, so macOS
  also runs a copy downloaded with a web browser. In 0.1.0-rc.4 they were signed but not
  notarized. The commands do not change.

## 0.1.0-rc.4 - 2026-12-17

- `bitfort import --from dotenvx <file>` moves a file that dotenvx encrypted into the vault. It
  runs `dotenvx get` and stores the values that `dotenvx run` gives the app. A plain
  `bitfort import` of such a file now stops, where it stored the ciphertext as the values. (#31)
- Before dotenvx decrypts with a `.env.keys` that git does not track, `import --from dotenvx`
  shows the key file's path and asks whether it is yours; off a terminal, add `--yes`. It stops
  when any repository above the folder tracks that key file, when the file or its key file is a
  symbolic link, and when the file's path has a comma or ends in white space. The command that a
  plain `import` suggests for a dotenvx file now keeps `--env` and `--dir`. (#32)
- Every git call that bitfort makes refuses a bare repository it finds in a folder, so a
  repository cannot plant one for git to read in place of `.git`. (#32)

## 0.1.0-rc.3 - 2026-12-06

- `bitfort run --redact` replaces each secret value in the command's piped output with
  `[REDACTED:KEY]`, for output that an AI agent or a log reads. (#18)
- `bitfort init` writes a short block of rules for coding agents into `AGENTS.md`, and into an
  existing `CLAUDE.md` that does not import `AGENTS.md`. `--no-agents-md` skips it. (#19)
- `bitfort status` checks the plaintext `.env` files in the project root against the vaults you
  can open. It names a file that still holds a vault value, and the keys a file has that no vault
  holds. (#20)

## 0.1.0-rc.2 - 2026-12-05

- The vault is encrypted to post-quantum keys: age's hybrid of ML-KEM-768 and X25519. A key or
  a vault from 0.1.0-rc.1 is refused; make a new identity and a new project. (#15)
- `BITFORT_IDENTITY` alone is a read-only identity. `bitfort member add --agent` prints a
  read-only key by default, and `--read-write` also prints the signing key. (#14)
- `bitfort scan --staged` finds vault values in the files staged for a commit, and
  `bitfort hook install` runs it as a Git pre-commit hook. (#13)
- `status`, `verify`, `get` and `run` refuse a vault that is not addressed to a member the
  roster lists. A member's key has one accepted encoding, so a second copy of the key cannot hold
  a seat that `member rm` leaves behind. (#13)

## 0.1.0-rc.1 - 2026-11-27

The first release candidate, with these commands: `init`, `keygen`, `identity new`, `status`,
`set`, `get`, `unset`, `list`, `import`, `export`, `run`, `verify`, `anchor`, `member add` (also
`--agent`), `member rm`, `member list`, `rotate`, `env add`, `env list`, `resolve`, `completions`
and `man`. The release has archives for macOS (Apple silicon and Intel) and Linux (x86_64 and
arm64, static), each with a build attestation.
