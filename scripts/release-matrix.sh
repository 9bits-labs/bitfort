#!/usr/bin/env bash
# Leaves the macOS archives out of the build matrix of a pull request that changes no release
# file, for the `plan` job of .github/workflows/release.yml. GitHub often has no free macOS
# runner, and `verify macos` in ci.yml already compiles and links both macOS targets. A version
# tag does not use this script: it builds every target.
#
#   scripts/release-matrix.sh <dist-plan.json>    (prints the plan on one line)
#
# HEAD must be the merge commit that GitHub makes for a pull request, with its first parent (the
# base branch) fetched. git compares the paths below itself, so no file name from the pull request
# reaches the shell.
set -euo pipefail

plan=${1:?usage: scripts/release-matrix.sh <dist-plan.json>}

# What can break a signed macOS archive although ci.yml builds both targets.
release_files=(
  .github/workflows/release.yml
  dist-workspace.toml
  scripts/release-matrix.sh
  scripts/install-dist.sh
  scripts/sign-macos.sh
  scripts/notarize-macos.sh
  Cargo.toml
  Cargo.lock
  ':(glob)crates/*/Cargo.toml'
  .cargo/config.toml
  rust-toolchain.toml
)

status=0
git diff --quiet HEAD^1 HEAD -- "${release_files[@]}" || status=$?
case $status in
  0)
    echo "release-matrix: no release file changed; the macOS archives are left out" >&2
    jq -c '.ci.github.artifacts_matrix.include
      |= map(select(any(.targets[]; endswith("-apple-darwin")) | not))' "$plan"
    ;;
  1)
    echo "release-matrix: a release file changed; every target is built" >&2
    jq -c . "$plan"
    ;;
  *)
    echo "release-matrix: git could not compare HEAD with its first parent" >&2
    exit 1
    ;;
esac
