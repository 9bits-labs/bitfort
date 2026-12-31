# Releasing

How a `bitfort` release is made. The release workflow (`.github/workflows/release.yml`, built
with dist) builds, signs, notarizes and publishes; these are the steps around it, in order.

## 1. The version PR

- Run `scripts/set-version.sh <version>`. It sets the version in `Cargo.toml`
  (`[workspace.package]`) and `Cargo.lock`, sets each install pin (`TAG=v<version>`,
  `TAG: v<version>`) in `README.md` and `docs/*.mdx`, and renames `## Unreleased` in
  `CHANGELOG.md` to `## <version> - <YYYY-MM-DD>`, with today's UTC date. The test
  `install_pins_name_this_version` fails while a pin differs from `Cargo.toml`.
- Before 1.0, a change to an on-disk format gets a new minor version, as 0.4.0 did, never a patch
  version. The release notes say that every member of a team and every CI pin upgrade together,
  because the previous version need not read the new format (`docs/SPEC.md` §4.6).
- The date in the heading is the UTC date of the tag: change it if you tag on another day.
  Check that the section lists every change a user sees since the last release. dist uses this
  section as the release notes and its heading as the release title.
- Check it: `./target/debug/bitfort --version` prints the new version, and
  `dist plan --tag=v<version>` announces the release (use dist 0.33.1 from
  `scripts/install-dist.sh`). dist refuses a tag that does not match `Cargo.toml`.
- Commit with `git commit -s`, titled `chore(release): set the version to <version>`.

## 2. Approval, merge and tag

- A maintainer approves the PR, the merge and the tag. Merge only when every check passes.
- Merge with `gh pr merge <number> --merge --admin`. A ruleset lets only an administrator change
  `main`, and only through a pull request, so `gh` refuses the merge without `--admin`. The
  required checks have no bypass: with `--admin` they must still pass.
- The ruleset `tag creation` lets nobody create a tag. Open it on github.com (Settings, Rules,
  Rulesets), set its enforcement to **Disabled**, and save.
- Tag the merge commit with an annotated tag, then push it:

  ```sh
  git tag -a v<version> -m "v<version>" <merge commit>
  git push origin v<version>
  ```

- Set the ruleset to **Active** again at once. While it is off, a push alone can create a tag. This
  prints `active`:

  ```sh
  gh api repos/9bits-labs/bitfort/rulesets/30991039 --jq .enforcement
  ```

- A tag with a `-` in it (`v0.1.0-rc.5`) makes a pre-release. A stable tag also publishes the
  Homebrew formula to `9bits-labs/homebrew-tap`.

## 3. The release run

The jobs that read a secret use the `release` environment, so each waits for a maintainer:

- The macOS build jobs wait first. One approval covers both.
- `publish-homebrew-formula` waits last, after the GitHub Release exists. Only a stable tag has it.

To approve, open the run on github.com and choose **Review deployments**. Before that, check that
the run is for the tag you pushed and that its commit is the merge commit. If you did not push the
tag, reject it. Approve only on the website. GitHub also accepts an approval through its API, but a
person must decide, so never use `gh` or a script for it. A job that nobody approves for 30 days
fails.

After the approval, watch the run with `gh run watch <run id>`. The macOS jobs sign the binaries
with the Developer ID, then send them to Apple for notarization and wait up to 30 minutes for the
answer.

A macOS job that gets no runner ends as `cancelled` after 15 minutes, with no step run.
`rerun-lost-jobs.yml` runs it again, up to 10 attempts in all. Each new attempt waits for a new
approval, so look at the run again until both macOS jobs have started. After the tenth, use
`gh run rerun <run id> --failed`. A self-hosted Mac is not a way out: section 4 verifies the files
with `--deny-self-hosted-runners`.

## 4. Verify the release

Download every file into an empty folder:
`gh release download v<version> -R 9bits-labs/bitfort -D <folder>`. Then:

- `shasum -a 256 -c sha256.sum` reports OK for each archive. On macOS it also warns about one
  badly formatted line: the empty last line that dist writes.
- `gh release verify v<version> -R 9bits-labs/bitfort` passes.
- Each file passes:

  ```sh
  gh attestation verify <file> --repo 9bits-labs/bitfort \
    --signer-workflow 9bits-labs/bitfort/.github/workflows/release.yml \
    --source-ref refs/tags/v<version> --deny-self-hosted-runners
  ```

- Each macOS binary: `codesign -dvvv` shows `Identifier=dev.9bits.bitfort`,
  `Authority=Developer ID Application: 9bits LLC (4PPGM73DWS)`, `TeamIdentifier=4PPGM73DWS`, the
  hardened runtime (`flags=0x10000(runtime)`) and a `Timestamp=`, and
  `codesign --verify --strict` passes.
- Notarization: the log of each macOS job says `notarize-macos: Apple accepted ...`. On a copy of
  each binary with the download flag set
  (`xattr -w com.apple.quarantine "0081;$(printf %x $(date +%s));Safari;" <copy>`),
  `spctl -a -t install -vv <copy>` says `accepted source=Notarized Developer ID`.
  `spctl -a -t exec` rejects every bare command-line binary as "not an app", so it is not the
  check here.
- A stable release: `brew install 9bits-labs/tap/bitfort` installs it, and `bitfort --version`
  prints its version.

## 5. After the release

Tell the maintainers of the website the new tag. Its install pages and its CLI reference name a
release, and they move to the new one.

## Traps

- **Releases are immutable.** Once a release is published, its tag and files cannot change, and a
  tag whose release failed to publish can be used up. After a failed release, make the next
  version (`-rc.N+1`) instead of moving the tag.
- **Notarization can take longer than 30 minutes.** Apple's first review for a new team did. The
  macOS jobs then fail, and no release is made, so the tag stays usable. Once Apple
  accepts the submissions (`xcrun notarytool history`), run the failed jobs again with
  `gh run rerun <run id> --failed`, and approve them again.
- **The signing secrets.** They are secrets of the `release` environment, not of the repository. A
  stable tag fails without the six that the header of `release.yml` names (`CODESIGN_*`,
  `NOTARY_*`). A pre-release tag without them still publishes, with macOS binaries that are not
  signed or not notarized. Read the step logs: a secret that is set shows as `***`, and an empty one
  shows as nothing. After a wrong value, no release is made: set the secret again with
  `gh secret set <name> --env release`, then run the failed jobs again.
- **The tap key.** `HOMEBREW_TAP_KEY`, also in the environment, is the private half of a deploy key
  of `9bits-labs/homebrew-tap`. The formula rehearsal does not use it. If the formula job fails on
  it, the GitHub Release already exists: replace the key, then run only that job again.
