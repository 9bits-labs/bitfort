#!/usr/bin/env bash
# The OS keyring path (docs/SPEC.md §3.1), which every other test avoids by giving the identity
# in the environment. Runs the two ignored keyring tests: the core round trip, and the CLI test
# in crates/cli/tests/keyring.rs.
#
# Linux: the script starts its own D-Bus session bus and gnome-keyring (packages dbus-daemon,
# dbus-bin, gnome-keyring), as a desktop login does. The bus ends with the script, and
# gnome-keyring keeps its collection and its control socket in a temporary XDG_DATA_HOME and
# XDG_RUNTIME_DIR, so the user's own keyring and its daemon are never opened or replaced.
#
# macOS: the tests use the login keychain. The CLI test writes the real `bitfort`/`identity`
# item and leaves it there, so it refuses to start when an identity already exists. Run the
# script on an account with no identity that you can throw away, such as a CI runner.
#
#   ./scripts/check-keyring.sh
set -euo pipefail

if [ "$(uname -s)" = Linux ]; then
  if [ "${1:-}" != --in-session ]; then
    data=$(mktemp -d)
    trap 'rm -rf "$data"' EXIT
    mkdir -m 700 "$data/run"
    XDG_DATA_HOME=$data XDG_RUNTIME_DIR=$data/run dbus-run-session -- "$0" --in-session
    exit
  fi
  # The password only unlocks the collection that this run creates.
  printf %s throwaway | gnome-keyring-daemon --unlock --components=secrets >/dev/null
fi

# The same package selection as `cargo test --workspace`, so CI builds nothing again.
tests=(keystore::tests::keyring_roundtrip keyring::init_stores_the_identity_and_later_commands_load_it)
out=$(cargo test --workspace --no-fail-fast --lib --test suite -- --ignored --exact \
  "${tests[@]}" 2>&1 | tee /dev/stderr)
# A filter that matches no test passes without running one, so each test must report ok.
for test in "${tests[@]}"; do
  if ! grep -qx "test $test ... ok" <<<"$out"; then
    echo "FAIL: $test did not run" >&2
    exit 1
  fi
done
