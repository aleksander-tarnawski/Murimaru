#!/usr/bin/env bash
# Builds the release binaries in an Alpine container and leaves them in release/, with SHA256SUMS.
#
# The binaries are static (musl, static-pie): the same files run on the Alpine server and on any other Linux
# (Arch, Debian, Ubuntu…). Only Docker (or Podman) is needed on this computer.
#
#   scripts/compile.sh                 builds murimaru (the client): what changes from one day to the next
#   scripts/compile.sh node            also builds murimaru-node, into release/murimaru-node.new
#   scripts/compile.sh wallet          also builds murimaru-wallet, the window, on this computer (needs GTK 4:
#                                      on Arch, pacman -S gtk4 base-devel). It links this system's GTK, so it
#                                      is for this Linux and similar ones, not static like the others
#   scripts/compile.sh --upload        and then uploads murimaru and SHA256SUMS to the GitHub Release
#   scripts/compile.sh --rebuild-image builds the build image again (new Rust, new packages)
#
# murimaru-node is never replaced by itself: the node carries the runtime, and the runtime goes into the genesis.
# A node built again, even from the same code, may not join the running round. Replace release/murimaru-node
# only at the start of a round, and on every server at the same time.
#
# Settings by environment: DOCKER (docker, podman, "sudo docker"), RELEASE_TAG (tesutonetto-wan-r1).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RELEASE="$ROOT/release"
IMAGE="murimaru-build"
TAG="${RELEASE_TAG:-tesutonetto-wan-r1}"
NODE=0
WALLET=0
UPLOAD=0
REBUILD=0
for arg in "$@"; do
  case "$arg" in
    node) NODE=1 ;;
    --upload) UPLOAD=1 ;;
    --rebuild-image) REBUILD=1 ;;
    wallet) WALLET=1 ;;
    -h | --help) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $arg (see scripts/compile.sh --help)" >&2; exit 1 ;;
  esac
done

# Docker without sudo if this user may use it; if not, with sudo.
if [ -n "${DOCKER:-}" ]; then
  read -r -a D <<< "$DOCKER"
elif docker info > /dev/null 2>&1; then
  D=(docker)
elif command -v podman > /dev/null; then
  D=(podman)
else
  D=(sudo docker)
fi

# The build image, made once: Alpine with Rust, the wasm targets and what the build needs.
if [ "$REBUILD" = 1 ] || ! "${D[@]}" image inspect "$IMAGE" > /dev/null 2>&1; then
  echo "Making the build image $IMAGE (only the first time)..."
  "${D[@]}" build -t "$IMAGE" - << 'EOF'
FROM rust:alpine
RUN apk add --no-cache bash build-base clang clang-dev protoc protobuf-dev patch perl linux-headers curl binutils \
 && rustup target add wasm32v1-none wasm32-unknown-unknown \
 && rustup component add rust-src
EOF
fi

PACKAGES="-p murimaru-client"
[ "$NODE" = 1 ] && PACKAGES="$PACKAGES -p murimaru-node"
mkdir -p "$HOME/.cargo/registry" "$RELEASE"

echo "Building: $PACKAGES"
# As root inside the container (the patches and cargo need it), then the files are given back to this user.
"${D[@]}" run --rm \
  -v "$ROOT":/src -v "$HOME/.cargo/registry":/usr/local/cargo/registry -w /src \
  -e OWNER="$(id -u):$(id -g)" -e PACKAGES="$PACKAGES" \
  "$IMAGE" sh -c '
    trap "chown -R \$OWNER /src/chain/target-alpine /src/chain/vendor /usr/local/cargo/registry 2>/dev/null" EXIT
    set -e
    scripts/patches.sh
    cd chain && CARGO_TARGET_DIR=/src/chain/target-alpine cargo build --release $PACKAGES
    strip -o /src/release/murimaru target-alpine/release/murimaru
    if echo "$PACKAGES" | grep -q murimaru-node; then
      strip -o /src/release/murimaru-node.new target-alpine/release/murimaru-node
    fi
    chown $OWNER /src/release/murimaru*
  '

# The window: built here, against this system's GTK (it cannot be static).
if [ "$WALLET" = 1 ]; then
  echo "Building the window (murimaru-wallet) on this computer..."
  command -v cargo > /dev/null || { echo "cargo is missing: install Rust (rustup)" >&2; exit 1; }
  pkg-config --exists gtk4 || { echo "GTK 4 is missing: on Arch, sudo pacman -S gtk4 base-devel" >&2; exit 1; }
  (cd "$ROOT/chain" && CARGO_TARGET_DIR="$ROOT/chain/target-wallet" cargo build --release -p murimaru-client --features gtk)
  strip -o "$RELEASE/murimaru-wallet" "$ROOT/chain/target-wallet/release/murimaru"
fi

# The template of the network goes with the binaries.
cp "$ROOT/chain/node/tesutonetto-wan.json" "$RELEASE/tesutonetto-wan.json"

cd "$RELEASE"
files=()
for f in murimaru murimaru-node murimaru-wallet tesutonetto-wan.json; do [ -f "$f" ] && files+=("$f"); done
sha256sum "${files[@]}" > SHA256SUMS
echo
cat SHA256SUMS
if [ "$NODE" = 1 ]; then
  echo
  echo "New node in release/murimaru-node.new. It is not published: replace release/murimaru-node with it only"
  echo "at the start of a round, on every server at the same time."
  if [ -f murimaru-node ] && cmp -s murimaru-node murimaru-node.new; then
    echo "(It is identical to the current one.)"
  fi
fi

if [ "$UPLOAD" = 1 ]; then
  # SHA256SUMS must keep covering the node that the release already has.
  [ -f murimaru-node ] || { echo "release/murimaru-node is missing: put the published node there first" >&2; exit 1; }
  command -v gh > /dev/null || { echo "gh is missing: install github-cli and run gh auth login" >&2; exit 1; }
  # Only what does not touch the genesis: the client and the checksums.
  up=(murimaru SHA256SUMS)
  [ -f murimaru-wallet ] && up+=(murimaru-wallet)
  gh release upload "$TAG" "${up[@]}" --clobber --repo aleksander-tarnawski/Murimaru
  echo "Uploaded to the release $TAG: ${up[*]}"
fi
