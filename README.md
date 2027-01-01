# <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg"><img src="docs/images/logo-light.svg" alt="" width="32" height="32" align="absmiddle"></picture> BitFort

[![ci](https://github.com/9bits-labs/bitfort/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/9bits-labs/bitfort/actions/workflows/ci.yml?query=branch%3Amain)

Encrypted secrets for your team and your AI agents.

Website: [bitfort.dev](https://bitfort.dev/?ref=readme). Documentation: [bitfort.dev/docs](https://bitfort.dev/docs?ref=readme).

BitFort™ encrypts your `.env` into files that you commit to Git. Each person and each agent has
its own key. An agent's key reads one environment, and one command removes it. BitFort decrypts the
files when you run your app, so no plaintext copy is ever stored.

```bash
bitfort init                      # create .bitfort/, pin the trust anchor, sign roster v1
bitfort import .env               # migrate what you already have, then delete the .env
bitfort set STRIPE_KEY            # add one secret, read without echo
bitfort run -- npm run dev        # decrypt into the child's environment, and nowhere else
```

`init` adds `.env*` to `.gitignore` when Git does not ignore `.env` yet, and prints the `git add`
command for the files it wrote. Commit them, `.gitignore` included, so that every clone ignores
`.env` files too. On a terminal, `init` offers to make that commit for you.

`.bitfort/config.toml` records the project and its pinned trust anchor. Each environment then has
its own directory under `.bitfort/environments/`, holding a signed roster of public keys
(`keys.json`), the chain that proves how that roster got there (`chain.json`), and the encrypted
vault (`vault.enc`). All of it is meant to be committed. Every clone keeps a copy of the vault, so
it is encrypted with [age](https://age-encryption.org) to hybrid post-quantum keys (ML-KEM-768
plus X25519). Rosters and vaults carry two signatures, Ed25519 and SLH-DSA-SHA2-128s, which is
post-quantum, and both must verify. A teammate joins by sending an invite blob:

```bash
bitfort keygen                    # on their machine: print an invite
bitfort member add bfinvite3:...  # a maintainer adds them and re-encrypts
bitfort verify                    # anyone: the roster verifies against the pinned anchor
```

An AI agent gets a key of its own, for one environment. By default the key reads and cannot
write, and removing the agent re-encrypts the vault without it:

```bash
(umask 077; bitfort --env development member add --agent claude-web > ~/agent.key)
bitfort --env development member rm claude-web
```

`member rm` changes one environment. If the member has the same key in another environment, it says
so and prints the command that removes them there.

## Install

With Homebrew, on macOS or Linux:

```bash
brew install 9bits-labs/tap/bitfort
```

Or download a release from the [releases page](https://github.com/9bits-labs/bitfort/releases): a
static binary for macOS (Apple silicon and Intel) and for Linux (x86_64 and arm64), built by
GitHub Actions with a build attestation. The macOS binaries are signed with the 9bits LLC
Developer ID and notarized by Apple. Download one and check the attestation before you run it:

```bash
TAG=v0.6.2                                   # the release you want
ARCHIVE=bitfort-aarch64-apple-darwin.tar.xz  # or bitfort-x86_64-apple-darwin.tar.xz,
                                             # bitfort-x86_64-unknown-linux-musl.tar.xz,
                                             # bitfort-aarch64-unknown-linux-musl.tar.xz
gh release download "$TAG" -R 9bits-labs/bitfort -p "$ARCHIVE"
gh attestation verify "$ARCHIVE" --repo 9bits-labs/bitfort \
  --signer-workflow 9bits-labs/bitfort/.github/workflows/release.yml \
  --source-ref "refs/tags/$TAG"
tar -xJf "$ARCHIVE"                          # the binary is ${ARCHIVE%.tar.xz}/bitfort
```

`gh attestation verify` refuses a file that changed after the build, or that another workflow or
another tag built. Without `gh`, check the archive against its `.sha256` file from the same
release; that catches only a damaged download, because both files come from the same place.

To build from source, use Rust 1.96 or newer:

```bash
cargo build --release             # target/release/bitfort
```

## What it does not do

- No server, no daemon, no account. The vault lives in your repository.
- No central audit log. What happened is what git recorded.
- No protection of the running process. Secrets are plaintext in the child's environment by
  design, so anything that can read that process can read them.
- No recovery of a lost key. Private keys stay in the OS keyring, and nothing escrows them.
- No access per secret. A key that opens an environment reads every value in it, an agent's key
  included.
- No protection from an agent that runs as you. It uses your keyring, so it can decrypt whatever
  you can.
- No removal from Git history. A removed member can still decrypt each vault in the history that
  was encrypted to their key, so change each credential at its source. See
  [Rotation and revocation](https://bitfort.dev/docs/rotation?ref=readme).
- No Windows build. The releases are for macOS and Linux.

## Support policy

The supported artifact is the `bitfort` binary. The crates in `crates/` are not published to
crates.io, carry no stable API, and may change shape in any commit. Build against the binary and
the on-disk format, never against the crates.

## Documentation

The user documentation is at [bitfort.dev/docs](https://bitfort.dev/docs?ref=readme). This
repository holds these documents:

- [`docs/SPEC.md`](docs/SPEC.md) is the design source of truth: the on-disk format, the signing
  bytes, the verification model, and the threat model with what each row does and does not cover.
- [`docs/FORMAT.md`](docs/FORMAT.md) is the on-disk format at the byte level, with test vectors,
  for anyone writing a compatible implementation.
- [`docs/cli.mdx`](docs/cli.mdx) is the command reference, pinned to the binary by a test that
  fails the build when the two drift.
- [`docs/threat-model.mdx`](docs/threat-model.mdx),
  [`docs/troubleshooting.mdx`](docs/troubleshooting.mdx), [`docs/ci.mdx`](docs/ci.mdx) and
  [`docs/cloud-agents.mdx`](docs/cloud-agents.mdx) are the user pages: what BitFort defends,
  what an error means, and how to run it in CI and for a cloud coding agent.

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Report a security problem to
[security@bitfort.dev](mailto:security@bitfort.dev), not in a public issue;
[`SECURITY.md`](SECURITY.md) has the details.

## Licence

Apache-2.0. See [`LICENSE`](LICENSE).

BitFort is a trademark of 9bits LLC. [`TRADEMARK.md`](TRADEMARK.md) says how you may use the name.
