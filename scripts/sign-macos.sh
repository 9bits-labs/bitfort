#!/usr/bin/env bash
# Sign the macOS binaries in the archives that `dist build` made, with a Developer ID, for the
# release workflow (release.yml, build-local-artifacts).
#
# dist 0.33.1 can sign (`macos-sign`), but it does not pass `--timestamp`, and without it
# codesign(1) promises no secure timestamp, which notarization needs; it also makes its keychain
# the default one. So this script signs after `dist build`: it unpacks each macOS archive the
# manifest lists, signs the executables with the hardened runtime and a secure timestamp, packs
# the archive again, and writes the new SHA-256 into the archive's `.sha256` file and into the
# manifest, where dist's later jobs read it.
#
#   scripts/sign-macos.sh <dist-manifest.json>
#   scripts/sign-macos.sh --test-identity <dist-manifest.json>
#
# The identity comes from three variables: CODESIGN_IDENTITY (the certificate's name, such as
# "Developer ID Application: 9bits LLC (TEAMID)"), CODESIGN_CERTIFICATE (the .p12 file, base64)
# and CODESIGN_CERTIFICATE_PASSWORD. With any of them missing, the script changes nothing and
# exits 0, unless REQUIRE_SIGNING=1, which a stable release tag sets: then it fails, because a
# release is immutable and an unsigned one could not be fixed. `--test-identity` signs with a
# throwaway self-signed certificate and no timestamp (Apple's timestamp server may refuse an
# identity that Apple did not issue), so a pull request runs the same steps without the real
# certificate.
#
# The keychain is a temporary file and never the default keychain. While the script signs, it is
# first on the user's keychain search list, where codesign looks for the private key on a GitHub
# macOS runner; the old list comes back when the script exits.
set -euo pipefail

# The identifier names the company that signs (9bits.dev). It is part of the designated
# requirement that a keychain item trusts, so a change after a stable release makes some macOS
# versions ask again before `bitfort` reads the identity.
identifier=${CODESIGN_IDENTIFIER:-dev.9bits.bitfort}
timestamp=--timestamp
test_identity=0
if [ "${1:-}" = --test-identity ]; then
  test_identity=1
  shift
fi
manifest=${1:?usage: sign-macos.sh [--test-identity] <dist-manifest.json>}

work=$(mktemp -d)
keychain=$work/signing.keychain-db
# The user's keychain search list before this script changed it, one path per element.
search_list=()
cleanup() {
  if [ -f "$keychain" ]; then
    security list-keychains -d user -s ${search_list[@]+"${search_list[@]}"} || true
    security delete-keychain "$keychain" || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

if [ "$test_identity" = 1 ]; then
  /usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$work/key.pem" -out "$work/cert.pem" -subj "/CN=BitFort Test Signing" \
    -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=critical,codeSigning" 2>/dev/null
  CODESIGN_CERTIFICATE_PASSWORD=$(/usr/bin/openssl rand -hex 16)
  /usr/bin/openssl pkcs12 -export -inkey "$work/key.pem" -in "$work/cert.pem" \
    -out "$work/test.p12" -passout "pass:$CODESIGN_CERTIFICATE_PASSWORD"
  CODESIGN_CERTIFICATE=$(base64 <"$work/test.p12")
  CODESIGN_IDENTITY="BitFort Test Signing"
  timestamp=--timestamp=none
fi

if [ -z "${CODESIGN_IDENTITY:-}" ] || [ -z "${CODESIGN_CERTIFICATE:-}" ] ||
  [ -z "${CODESIGN_CERTIFICATE_PASSWORD:-}" ]; then
  if [ "${REQUIRE_SIGNING:-0}" = 1 ]; then
    echo "FAIL: this release must be signed, and CODESIGN_IDENTITY, CODESIGN_CERTIFICATE or" \
      "CODESIGN_CERTIFICATE_PASSWORD is not set" >&2
    exit 1
  fi
  echo "sign-macos: no signing identity is set; the binaries keep the linker's ad-hoc signature"
  exit 0
fi

echo "sign-macos: creating a temporary keychain"
keychain_password=$(/usr/bin/openssl rand -hex 16)
security create-keychain -p "$keychain_password" "$keychain"
security set-keychain-settings -lut 3600 "$keychain"
security unlock-keychain -p "$keychain_password" "$keychain"
while IFS= read -r line; do
  line=${line#"${line%%[![:space:]]*}"}
  line=${line#\"}
  line=${line%\"}
  [ -n "$line" ] && search_list+=("$line")
done < <(security list-keychains -d user)
security list-keychains -d user -s "$keychain" ${search_list[@]+"${search_list[@]}"}
echo "sign-macos: importing the signing identity"
printf %s "$CODESIGN_CERTIFICATE" | base64 --decode >"$work/identity.p12"
security import "$work/identity.p12" -k "$keychain" -P "$CODESIGN_CERTIFICATE_PASSWORD" \
  -f pkcs12 -T /usr/bin/codesign >/dev/null
rm "$work/identity.p12"
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$keychain_password" \
  "$keychain" >/dev/null

# The macOS archives that this `dist build` made: in CI the manifest lists the archives of every
# target, and `upload_files` names the ones this job built, by path.
archives=$(jq -r '.artifacts as $artifacts | .upload_files[]
  | select(endswith(".tar.xz"))
  | . as $path | ($path | split("/") | last) as $name
  | select($artifacts[$name].kind == "executable-zip")
  | select(any($artifacts[$name].target_triples[]; endswith("-apple-darwin")))
  | $path' "$manifest")
if [ -z "$archives" ]; then
  echo "sign-macos: the manifest lists no macOS archive"
  exit 0
fi

for archive in $archives; do
  name=$(basename "$archive")
  top=${name%.tar.xz}
  unpacked=$work/$top
  rm -rf "$unpacked"
  tar -xJf "$archive" -C "$work"
  while IFS= read -r exe; do
    codesign --force --sign "$CODESIGN_IDENTITY" --keychain "$keychain" \
      --identifier "$identifier" --options runtime "$timestamp" "$unpacked/$exe"
    codesign --verify --strict "$unpacked/$exe"
    echo "sign-macos: signed $top/$exe as $identifier"
  done < <(jq -r --arg n "$name" \
    '.artifacts[$n].assets[] | select(.kind == "executable") | .path' "$manifest")

  # macOS tar would add `._` files for extended attributes; none of them belongs in a release.
  COPYFILE_DISABLE=1 tar --no-mac-metadata --no-xattrs --uid 0 --gid 0 \
    -cJf "$work/$name" -C "$work" "$top"
  mv "$work/$name" "$archive"
  sum=$(shasum -a 256 "$archive" | cut -d' ' -f1)
  # The same bytes as dist's own checksum file: the sum, " *", the name, two newlines.
  printf '%s *%s\n\n' "$sum" "$name" >"$archive.sha256"
  jq --arg n "$name" --arg s "$sum" '.artifacts[$n].checksums.sha256 = $s' "$manifest" \
    >"$work/manifest.json"
  mv "$work/manifest.json" "$manifest"
  echo "sign-macos: $name is now $sum"
done

