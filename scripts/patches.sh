#!/usr/bin/env bash
# Builds chain/vendor/ with the patched copies of crates.io crates that Murimaru uses (DECISIONS B101).
#
# The repository does not carry those copies, only the patches (chain/patches/<crate>-<version>.patch). This
# script takes the exact original from crates.io (from cargo's cache or, if it is not there, downloads it),
# checks its SHA-256, applies the patch and leaves it in chain/vendor/<crate>-<version>/. If it is already
# built with the same patch, it does nothing. Run it before building the chain, and again if a patch changes.
#
#   scripts/patches.sh          builds what is missing
#   scripts/patches.sh --redo   deletes and builds everything again
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CHAIN="$ROOT/chain"
VENDOR="$CHAIN/vendor"
REDO=0
[ "${1:-}" = "--redo" ] && REDO=1

# crate version sha256-of-the-original-.crate
ORIGINALS="
litep2p 0.18.0 398894708481cfebe3e7df02e63ec92b9b253f4fea7aba845dfb7ddc1862e383
"

sha256() {
  if command -v sha256sum > /dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

fetch() { # crate version destination
  local cached
  cached="$(ls "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/"$1-$2.crate" 2> /dev/null | head -1 || true)"
  if [ -n "$cached" ]; then
    cp "$cached" "$3"
  else
    echo "Downloading $1 $2 from crates.io..."
    curl -fsSL "https://static.crates.io/crates/$1/$1-$2.crate" -o "$3"
  fi
}

mkdir -p "$VENDOR"
echo "$ORIGINALS" | while read -r crate version want; do
  [ -n "$crate" ] || continue
  patch_file="$CHAIN/patches/$crate-$version.patch"
  dest="$VENDOR/$crate-$version"
  stamp="$dest/.murimaru-patch"
  have="$(sha256 "$patch_file")"
  if [ $REDO = 0 ] && [ -f "$stamp" ] && [ "$(cat "$stamp")" = "$have" ]; then
    echo "$crate $version: already patched."
    continue
  fi

  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  fetch "$crate" "$version" "$tmp/original.crate"
  got="$(sha256 "$tmp/original.crate")"
  if [ "$got" != "$want" ]; then
    echo "$crate $version: the original is not the expected one (SHA-256 $got). Nothing is touched." >&2
    exit 1
  fi
  tar -xzf "$tmp/original.crate" -C "$tmp"
  (cd "$tmp/$crate-$version" && patch -p1 -s --no-backup-if-mismatch < "$patch_file")
  rm -rf "$dest"
  mv "$tmp/$crate-$version" "$dest"
  echo "$have" > "$stamp"
  rm -rf "$tmp"
  trap - EXIT
  echo "$crate $version: patched into chain/vendor/$crate-$version."
done
