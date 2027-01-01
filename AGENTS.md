# BitFort

A secrets tool that keeps project config out of plaintext `.env` files: secrets live encrypted
in the repo (`vault.enc`), decryptable only by authorized developers' keys, and are injected into
a child process's environment at run time (`bitfort run -- npm run dev`).

**Design source of truth: [`docs/SPEC.md`](docs/SPEC.md).** Read the relevant section before
implementing. This file covers build, verification, and the invariants that must not regress -
not design and not general conventions (those are in SPEC "Tech stack").

## Workspace layout

Rust workspace; crate folders under `crates/` are not prefixed with `bitfort`.

| Folder | Package | Notes |
|---|---|---|
| `crates/core` | `bitfort-core` | Crypto, roster, vault engine. **No GUI/webview dependency, ever.** |
| `crates/cli` | `bitfort` | Hot-path CLI. Links only `bitfort-core`. Must run on bare Linux/CI. |

A desktop app is out of scope (`docs/SPEC.md` §9.2); do not scaffold one.

## Verification loop (run after every significant change)

"Significant" = any change to Rust source, `Cargo.toml`, or the on-disk/crypto formats. Docs- or
comment-only edits are exempt. Do not report a change done until every step below passes; paste
real output rather than inferring success from the code.

**Inner loop (optional accelerator).** While iterating, get faster test feedback with
`scripts/dev-fast.sh test --workspace` (nightly cranelift + parallel front-end, isolated
`target/cranelift/`). This is a correctness signal only - it is necessary, not sufficient. It
does not replace any step below. Cranelift produces slower binaries and says nothing about
release codegen, so always close out on the stable steps 1-3 and the behavioral run against the
**stable** binary.

**1. Mechanical.**

```sh
cargo fmt --all
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
./scripts/check-cli-build.sh
```

**2. Behavioral.** For any change with runtime behavior, prove it end-to-end by running the
binary, not just unit tests:

```sh
cargo build --workspace
./target/debug/bitfort --version        # -> "bitfort <the workspace version>"
# then drive the command you changed, e.g. ./target/debug/bitfort run -- printenv SOME_KEY
./scripts/check-heap-wipe.sh            # macOS only: no secret left in freed heap memory
```

`check-heap-wipe.sh` runs the debug binary through every command that handles a secret and
fails if a freed heap block still holds one (invariant 6). Normal tests cannot see this, because
the output is the same either way. It needs clang (Xcode command line tools); on Linux, skip it
and say so in the report. A new command that handles secrets gets a `watch` line in the script.

**CI.** `.github/workflows/ci.yml` runs step 1 on Linux, with clippy also for the two musl targets
of the release archives, and `cargo test` plus
`check-heap-wipe.sh` on macOS, for each pull request and each push to `main`. Both jobs also run
`check-keyring.sh`, the OS keyring path that every other test avoids; its header says where it
is safe to run. Two more ci.yml jobs gate nothing in the ruleset: `coverage report` (a table in
the job summary and an HTML artifact, no threshold) and `e2e release` (the CLI suite against a
release build for each Linux target of the archives, x86_64 and arm64 musl). `lint.yml` lints
the workflows. `mutants.yml` runs cargo-mutants on the lines each pull request changes, and on
the whole scope each week; `.cargo/mutants.toml` sets the scope and says what to do with a missed
mutant, and `.config/nextest.toml` sets the order of the tests. `deny.yml` runs cargo-deny
(advisories, yanked versions, licenses, sources) on each pull request that changes the dependencies,
and each week; `deny.toml` holds the rules and the reason for each ignored advisory.
`release.yml` builds the release archives (macOS and static-musl Linux, arm64 and x86_64) and the
Homebrew formula with dist (`dist-workspace.toml`) on each pull request that changes more than
documents (`paths-ignore` lists them), and publishes them on a version tag. A pull request builds
the macOS archives only when it changes a release file (`scripts/release-matrix.sh` lists them,
`scripts/test-release-matrix.sh` tests it, and `lint.yml` runs that test); the macOS job of ci.yml
builds both macOS targets each time. The header of release.yml lists the hand edits that
`dist generate` would undo. The formula job runs only for a stable tag, so `formula-rehearsal.yml` runs its commit step against a local copy of the tap, then installs from it, for
each pull request that changes release.yml. The release secrets are in the `release` environment: on
a tag, each job that reads one waits for a maintainer's approval on the website (`RELEASING.md` §3).
An agent never gives that approval.
`rerun-lost-jobs.yml` runs the failed jobs of a `ci` or `release` run again when GitHub gave them no
runner; it never repeats a job that failed in a step. `scripts/test-rerun-lost-jobs.sh` tests its logic,
and `lint.yml` runs that test.
CI does not replace this loop: it does not drive the command you changed, and it runs no
review.

**3. Review.** BitFort is a security product, so every significant change gets reviewed before
it is called done. Run against the diff, apply the results, then re-run steps 1-2:

- `/security-review` - audit for crypto and secret-handling flaws: key/identity leakage,
  signature-verification bypass, roster rollback/downgrade, plaintext secrets reaching disk or
  logs. Any finding that violates a "Security invariant" below is blocking.
- `/code-review` - correctness bugs in the diff.
- `/simplify` - reuse, simplification, and altitude cleanups (quality only, no behavior change).

Verify each finding from `/security-review` and `/code-review` before reporting it, and drop it
when any of these holds:

- A commit message, test, or code comment states the behavior as intended. Report it anyway only
  if that intent breaks a Security invariant below, and name the invariant.
- It claims runtime behavior (output, exit status, an error) and a run of the debug binary does
  not show it. Run the binary to check such a claim; when no run is possible, say so.
- It names a risk from code that does not exist yet ("a later change could ..."). That is a
  hardening idea, not a defect; list it apart from the findings.

Mark each finding that survives as reproduced (give the command and its output) or as read from
the code only.

A change to an on-disk format follows SPEC §4.6 "Format compatibility", with a test for each of its
rules (`crates/cli/tests/vault_format.rs` has those of the vault, and `anchor_format.rs` those of the
trust anchor).

Every change gets test coverage: a new function gets a unit test; a bug fix gets a regression
test that fails before the fix.

## Everyday commands

```sh
cargo test -p bitfort-core version_is_reported   # one test by name
cargo run -p bitfort -- --version                # run the CLI without building a path
cargo build --release                            # optimized binary at target/release/bitfort
./scripts/check-cli-build.sh                     # dependency audit (see invariant 5)
cargo mutants -j 4 --in-diff <(git diff "$(git merge-base main HEAD)")  # lines you changed; needs cargo-nextest
cargo llvm-cov --workspace                       # coverage table, as the `coverage report` job
cargo test --release -p bitfort --test suite     # as the `e2e release` job, which adds --target <musl target>
cargo +nightly fuzz run vault fuzz/corpus/vault fuzz/seeds/vault -- -max_total_time=300  # fuzz/README.md
```

Test harnesses arrive with the code that needs them: `assert_cmd` + `tempfile` are in use for the
CLI e2e suite. `crates/cli/tests/snapshots.rs` keeps `insta` snapshots of the files in the tree
and of command output, piped and on a terminal. A change of format or wording fails it until
the snapshot changes in the same commit:
`INSTA_UPDATE=always cargo test -p bitfort --test suite snapshots::`, then read the `.snap` diff.
`crates/cli/tests/histories.rs` generates attacks on the git history and checks that `get` never
gives a replaced value or one of another project. A defect found in the history checks gets its
steps in the named list there.
`crates/cli/tests/tamper_matrix.rs` runs every command against every kind of tampered signed
file. A new command gets a row there (the test fails until it has one), and a new way to tamper
with a signed file gets a `Tamper` entry.

## User docs

Every `docs/*.mdx` page is a user page for the binary; `cli.mdx` is the command reference. The
website copies them from each release tag. **A change to behavior updates the page that
describes it in the same PR**, so the pages at a tag describe that release.

The website builds each page as MDX. Write plain Markdown: frontmatter with `title` and
`description`, no `import` or `export` line, and no `<`, `{` or `}` outside code. A callout is a
GitHub alert at the top level: a `> [!NOTE]` or `> [!WARNING]` line, then body lines that start
with `>`. `crates/cli/tests/docs_reference.rs` fails on each of these rules. It also holds
`cli.mdx` to the binary's commands and flags, and each `TAG` pin to the workspace version, which
`scripts/set-version.sh` sets. A link to another page is a site path, such as `/docs/ci`; no
test checks that.

## Security invariants (what the loop guards)

Load-bearing. A change that breaks one is a regression even if tests pass. Details in `docs/SPEC.md`.

1. **No plaintext secrets at rest.** No command writes a plaintext secret file into the tree;
   `.env*` stays gitignored; no real secrets in committed fixtures.
2. **Roster verification on every path.** Commands that re-encrypt (`set`, `member *`, `rotate`,
   `env add`, ...) verify the signed roster before writing and refuse an unverified one. Read
   paths (`run`, `get`, `list`, `export`, `status`) refuse too: the verified roster is what
   authenticates the vault payload (invariant 7). There is no warn-and-continue tier.
3. **Anti-rollback.** `roster_version` is monotonic and must be `>=` the highest version ever
   committed for that environment's `keys.json` at any path (`git rev-list --full-history` and
   `git diff-tree`, counting only revisions signed by a maintainer of the roster being verified,
   and counting it superseded when a committed file holds a successor of it); reject downgrades.
   Revocation depends on this. A version alone does not decide it: a removed maintainer can sign a
   second roster from the one before the removal, so each roster in the verified line must come
   before every competitor in the commit graph (`crates/core/src/lineage.rs`; never by date), and
   with no order both are refused. The roster **chain** lives in `chain.json` in the tree, not in
   git history, so verification works in a shallow clone and outside a repository; git is the
   anti-rollback witness only, and where it cannot serve as one that must be reported, never
   folded into a zero. The witness `git` comes from an absolute `PATH` entry only
   (`crates/core/src/search_path.rs`): a relative entry such as `node_modules/.bin` is a folder
   of the repository, which would then choose the `git` that answers.
   The trust anchor has a witness too: `config.toml` is unsigned, so every path that verifies the
   roster refuses one whose anchor or `project_id` is not the first committed in HEAD's history, or
   does not match `BITFORT_ANCHOR` when that is set. The 64-bit `bf1:` form of an anchor is refused
   once the history holds the 128-bit `bf2:` one, which counts only when the keys that signed a
   committed roster v1 give it, and no roster v1 of another anchor with the same 64 bits came before
   that one (SPEC §4.6). The `bf3:` anchor, over three keys, takes the place of an older one only when
   HEAD's history shows that its holder signed the first two-signature roster of every environment
   (`crates/core/src/upgrade.rs`), and the older form is refused once one commit shows that in its own
   history. Those are two questions: with one for both, a merge would make the older format valid
   again. Never decide from `config.toml` which project a
   commit's vault belongs to: one put beside a rotated vault would hide the rotation.
4. **Deterministic signing bytes.** Roster and vault signatures are over RFC 8785 JCS with a
   per-payload domain tag, never ad-hoc key sorting - a byte-for-byte mismatch silently breaks
   verification. From schema 3 on there are two over the same bytes, Ed25519 and SLH-DSA-SHA2-128s,
   and both must verify: a path that accepts one of them gives up the post-quantum half. A signed field is never conditionally serialized: presence must not depend on
   value.
5. **The shipped CLI carries no GUI/webview dependency and no licensing code.** Keep
   `bitfort-core` and `bitfort` free of `tauri`/webkit so they load on headless Linux;
   `scripts/check-cli-build.sh` asserts it. The open CLI has no paid tier, license token, or
   token-signing code. `SigningKey::sign_payload` in `crates/core/src/dual.rs` signs any payload for a
   labelled use; the binary does not call it, and it knows nothing of tokens or licenses.
6. **Runtime secret hygiene.** Never log secret values or age identities; zeroize the parent's
   plaintext buffers after spawn (and on the error paths); `run` propagates the child's exit code
   and forwards signals. One deliberate exception: `run --redact` keeps the values it replaces
   until the child has exited and its output has closed, because it matches them in that output;
   the child holds the same values in its environment for that time. The `bitfort` binary's
   global allocator (`heap::WipeOnFree` in `crates/cli/src/heap.rs`) wipes every heap block
   before it is freed. It is the only thing that
   reaches the copies dependencies make (`serde_jcs`, `std::process::Command`) and the block a
   moving reallocation leaves, so removing or bypassing it is a regression even though every test
   still passes; `scripts/check-heap-wipe.sh` is what catches it. Any other binary that decrypts a
   vault installs it too. `run` strips `BITFORT_IDENTITY`, `BITFORT_SIGN_IDENTITY` and
   `BITFORT_IDENTITY_FILE` from the child, and `search_path::command` from every `git` and
   `dotenvx` bitfort starts, so the programs git starts from the user's config get none either.
   A variable that decides how a process runs (`PATH`,
   `NODE_OPTIONS`, `PYTHONPATH`, `PERL5LIB`, `LD_*`, `DYLD_*`, `GIT_*`, `BITFORT_*`) is refused
   at two boundaries: `Project::save_vault`, which every vault write goes through, and `run`/
   `export`, where vault contents become an environment. `Vault::decrypt` accepts one on
   purpose, so `list` and `status` can show what to remove. A secret's name must be an environment
   variable name at every boundary, a value may not carry a NUL (refused on the write side, so a
   vault already holding one still decrypts and can be repaired), and no error message quotes a
   `.env` line or a value.
   `export --format shell` emits POSIX single quotes only: `$'...'` is a bash extension that
   POSIX `sh` reads as literal `$` plus a plain quoted string, turning an escaped `'` into
   command injection.
7. **Vault origin authentication.** Every vault read verifies the payload signature and refuses a
   vault that no member of its roster signed, that names another project or environment, or that
   names another roster of the same version (`roster_digest`).
   Encryption proves nothing about authorship here - the roster's `enc_pubkey` values are public
   - so a decrypt path that skips this check hands an attacker's values to `run`. Only a roster
   member may write a vault, and the signature stays inside the payload: never move it to a
   sibling file, where an unsigned vault becomes representable. A vault with one signature beside a
   roster of schema 3 is refused: only `rotate --upgrade` reads one, to finish its own work. Two rules
   travel with it. The
   payload is checked against the roster it was **written for** - `keys.json`, or the `chain.json`
   link its `roster_version` names - because a vault older than the current roster was signed by
   a member of that older one, possibly the member since removed; checking it against today's
   roster calls an authentic file a forgery and leaves no repair. And the ciphertext must carry
   exactly as many recipient stanzas as that roster has members: a signature says who wrote the
   file, not who may open it.
