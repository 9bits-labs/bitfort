#!/usr/bin/env bash
# Tests scripts/release-matrix.sh on merge commits in a temporary repository, with a plan that
# `dist plan` 0.33.1 made here, cut down to a few of its fields.
#
#   scripts/test-release-matrix.sh
set -euo pipefail

script=$(cd "$(dirname "$0")" && pwd)/release-matrix.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# The settings of the person who runs this, such as commit signing, must not matter.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com

cat >"$tmp/plan.json" <<'JSON'
{
  "dist_version": "0.33.1",
  "announcement_tag": "v0.6.1",
  "ci": {"github": {
    "artifacts_matrix": {"include": [
      {"runner": "macos-15", "host": "aarch64-apple-darwin",
       "dist_args": "--artifacts=local --target=aarch64-apple-darwin",
       "targets": ["aarch64-apple-darwin"], "cache_provider": "github"},
      {"runner": "ubuntu-22.04-arm", "host": "aarch64-unknown-linux-gnu",
       "dist_args": "--artifacts=local --target=aarch64-unknown-linux-musl",
       "targets": ["aarch64-unknown-linux-musl"], "cache_provider": "github"},
      {"runner": "macos-15", "host": "aarch64-apple-darwin",
       "dist_args": "--artifacts=local --target=x86_64-apple-darwin",
       "targets": ["x86_64-apple-darwin"], "cache_provider": "github"},
      {"runner": "ubuntu-22.04", "host": "x86_64-unknown-linux-gnu",
       "dist_args": "--artifacts=local --target=x86_64-unknown-linux-musl",
       "targets": ["x86_64-unknown-linux-musl"], "cache_provider": "github"}]},
    "pr_run_mode": "upload"}}
}
JSON
all=$(jq -c . "$tmp/plan.json")
linux=$(jq -c 'del(.ci.github.artifacts_matrix.include[0, 2])' "$tmp/plan.json")

git init -q -b main "$tmp/repo"
cd "$tmp/repo"
mkdir -p .github/workflows .cargo crates/cli/src scripts
for file in .github/workflows/release.yml .github/workflows/ci.yml dist-workspace.toml \
  Cargo.toml Cargo.lock crates/cli/Cargo.toml crates/cli/src/main.rs .cargo/mutants.toml \
  scripts/release-matrix.sh scripts/install-dist.sh scripts/sign-macos.sh \
  scripts/notarize-macos.sh scripts/check-dco.sh; do
  echo "$file" >"$file"
done
git add .
git commit -q -m base
git tag base

failures=0
# report <case> <expected output> <expected exit status> <output> <exit status>
report() {
  if [ "$4" = "$2" ] && [ "$5" -eq "$3" ]; then
    echo "ok: $1"
  else
    echo "FAIL: $1: exit status $5, output: $4" >&2
    failures=$((failures + 1))
  fi
}
# check <case> <expected plan> <command that changes the tree>...
# The base branch moves on by a release file, as it can while a pull request is open.
check() {
  local name=$1 want=$2 output status=0
  shift 2
  git checkout -q -B topic base
  "$@"
  git add -A
  git commit -q -m change
  git checkout -q -B main base
  echo moved >>dist-workspace.toml
  git commit -q -a -m "main moves"
  git merge -q --no-ff -m merge topic
  output=$("$script" "$tmp/plan.json" 2>/dev/null) || status=$?
  report "$name" "$want" 0 "$output" "$status"
}
edit() { echo changed >"$1"; }

check "source code" "$linux" edit crates/cli/src/main.rs
check "another workflow" "$linux" edit .github/workflows/ci.yml
check "another script" "$linux" edit scripts/check-dco.sh
check "another file in .cargo" "$linux" edit .cargo/mutants.toml
check "a file name with shell syntax" "$linux" edit "\$(touch pwned)
Cargo.toml"
check "a Cargo.toml that is not a crate's" "$linux" \
  eval 'mkdir -p crates/cli/tests/data && edit crates/cli/tests/data/Cargo.toml'

for file in .github/workflows/release.yml Cargo.toml Cargo.lock crates/cli/Cargo.toml \
  scripts/release-matrix.sh scripts/install-dist.sh scripts/sign-macos.sh \
  scripts/notarize-macos.sh .cargo/config.toml rust-toolchain.toml; do
  check "$file" "$all" edit "$file"
done
check "dist-workspace.toml" "$all" eval 'echo topic | cat - dist-workspace.toml >t && mv t dist-workspace.toml'
check "a deleted release file" "$all" git rm -q scripts/sign-macos.sh
check "a renamed release file" "$all" git mv scripts/sign-macos.sh scripts/sign.sh

# A checkout without the parent, as with the default fetch-depth.
git clone -q --depth 1 "file://$tmp/repo" "$tmp/shallow"
cd "$tmp/shallow"
status=0
output=$("$script" "$tmp/plan.json" 2>/dev/null) || status=$?
report "no parent commit" "" 1 "$output" "$status"

[ "$failures" -eq 0 ] || { echo "FAIL: $failures cases" >&2; exit 1; }
