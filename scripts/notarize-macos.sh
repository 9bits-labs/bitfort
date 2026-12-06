#!/usr/bin/env bash
# Notarize the macOS binaries that scripts/sign-macos.sh signed, for the release workflow
# (release.yml, build-local-artifacts). Run it after the signing step, on the same manifest.
#
#   scripts/notarize-macos.sh <dist-manifest.json>
#
# Apple's notary service records each binary it accepts, and Gatekeeper looks that record up
# when someone opens a downloaded copy. A bare executable cannot carry the ticket itself:
# stapler(1) works only with disk images, installer packages and app bundles, so nothing in the
# archive changes and its checksums stay valid.
#
# It signs in with an App Store Connect API key, from three variables: NOTARY_KEY (the .p8 file,
# base64), NOTARY_KEY_ID and NOTARY_ISSUER. With any of them missing, the script changes nothing
# and exits 0, unless REQUIRE_SIGNING=1, which a stable release tag sets: then it fails.
set -euo pipefail

manifest=${1:?usage: notarize-macos.sh <dist-manifest.json>}

if [ -z "${NOTARY_KEY:-}" ] || [ -z "${NOTARY_KEY_ID:-}" ] || [ -z "${NOTARY_ISSUER:-}" ]; then
  if [ "${REQUIRE_SIGNING:-0}" = 1 ]; then
    echo "FAIL: this release must be notarized, and NOTARY_KEY, NOTARY_KEY_ID or NOTARY_ISSUER" \
      "is not set" >&2
    exit 1
  fi
  echo "notarize-macos: no notary key is set; nothing is notarized"
  exit 0
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
key=$work/notary-key.p8
(
  umask 077
  printf %s "$NOTARY_KEY" | base64 --decode >"$key"
)

# The macOS archives that this `dist build` made: in CI the manifest lists the archives of every
# target, and `upload_files` names the ones this job built, by path.
archives=$(jq -r '.artifacts as $artifacts | .upload_files[]
  | select(endswith(".tar.xz"))
  | . as $path | ($path | split("/") | last) as $name
  | select($artifacts[$name].kind == "executable-zip")
  | select(any($artifacts[$name].target_triples[]; endswith("-apple-darwin")))
  | $path' "$manifest")

for archive in $archives; do
  name=$(basename "$archive")
  top=${name%.tar.xz}
  tar -xJf "$archive" -C "$work"
  while IFS= read -r exe; do
    # The notary service takes a zip, a disk image or a package, not a bare executable.
    zip=$work/$top-$(basename "$exe").zip
    ditto -c -k --keepParent "$work/$top/$exe" "$zip"
    status=0
    xcrun notarytool submit "$zip" --key "$key" --key-id "$NOTARY_KEY_ID" \
      --issuer "$NOTARY_ISSUER" --wait --timeout 30m --output-format json \
      >"$work/result.json" || status=$?
    result=$(jq -r '.status // empty' "$work/result.json" 2>/dev/null || true)
    if [ "$status" -ne 0 ] || [ "$result" != Accepted ]; then
      echo "FAIL: notarization of $top/$exe ended with status '${result:-none}'" \
        "(notarytool exit $status)" >&2
      cat "$work/result.json" >&2 || true
      id=$(jq -r '.id // empty' "$work/result.json" 2>/dev/null || true)
      if [ -n "$id" ]; then
        xcrun notarytool log "$id" --key "$key" --key-id "$NOTARY_KEY_ID" \
          --issuer "$NOTARY_ISSUER" >&2 || true
      fi
      exit 1
    fi
    echo "notarize-macos: Apple accepted $top/$exe"
  done < <(jq -r --arg n "$name" \
    '.artifacts[$n].assets[] | select(.kind == "executable") | .path' "$manifest")
done
