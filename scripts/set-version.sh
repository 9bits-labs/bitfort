#!/usr/bin/env bash
# Sets the release version everywhere a version PR changes it (RELEASING.md, step 1):
#
# - `version` in the `[workspace.package]` table of Cargo.toml, and the workspace packages in
#   Cargo.lock (`cargo update --workspace`);
# - every install pin in README.md and docs/*.mdx: a line whose first word is `TAG=v<version>`
#   or `TAG:` followed by `v<version>`. The test `install_pins_name_this_version` reads the
#   pins the same way and fails when one differs from Cargo.toml;
# - the `## Unreleased` heading of CHANGELOG.md, which becomes `## <version> - <today, UTC>`.
#
# It checks the version, the version line of Cargo.toml and the `## Unreleased` heading before
# it changes anything, and changes CHANGELOG.md last, so after a failure it can run again with
# the same version.
#
#   scripts/set-version.sh <version>      e.g. 0.2.2 or 0.3.0-rc.1
set -euo pipefail

version=${1:?usage: scripts/set-version.sh <version>}
root=$(cd "$(dirname "$0")/.." && pwd)

if ! [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "set-version: '$version' is not a version such as 0.2.2 or 0.3.0-rc.1;" \
    "give it without the leading v" >&2
  exit 1
fi
# The lines of the [workspace.package] table, from its header to the next table.
package='/^\[workspace\.package\]$/,/^\[/'
table=$(sed -n "${package}p" "$root/Cargo.toml")
if ! grep -q '^version = "' <<<"$table"; then
  echo "set-version: found no version line in the [workspace.package] table of" \
    "$root/Cargo.toml" >&2
  exit 1
fi
if ! grep -q '^## Unreleased$' "$root/CHANGELOG.md"; then
  echo "set-version: found no '## Unreleased' heading in $root/CHANGELOG.md" >&2
  exit 1
fi

# Writes the output of `sed -E <expression>` back to each file. A temporary file, not `sed -i`:
# GNU and BSD sed read `-i` with no suffix differently, and a suffix leaves a backup file.
edit() {
  local expression=$1 file
  shift
  for file in "$@"; do
    sed -E "$expression" "$file" >"$file.set-version"
    mv "$file.set-version" "$file"
  done
}

edit "$package"'s/^version = ".*"$/version = "'"$version"'"/' "$root/Cargo.toml"
cargo update --workspace --quiet --manifest-path "$root/Cargo.toml"
shopt -s nullglob
edit 's/^([[:space:]]*TAG(=|:[[:space:]]+))v[^[:space:]]*/\1v'"$version"'/' \
  "$root/README.md" "$root"/docs/*.mdx
edit 's/^## Unreleased$/## '"$version - $(date -u +%Y-%m-%d)"'/' "$root/CHANGELOG.md"

echo "set-version: set $version; check the CHANGELOG section, then commit"
