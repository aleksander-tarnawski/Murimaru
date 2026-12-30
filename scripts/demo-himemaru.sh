#!/usr/bin/env bash
# Himemaru, the private layer, on this machine: a development node, deposits into the reserve, private
# payments to invoices and a withdrawal to a Terumaru account.
#
# Usage: scripts/demo-himemaru.sh            shows each step
#        scripts/demo-himemaru.sh --check    also checks the balances and ends with "All good" 
set -euo pipefail
cd "$(dirname "$0")/.."

BIN="${BIN_DIR:-chain/target/release}"
if [ -z "${BIN_DIR:-}" ]; then
  scripts/patches.sh
  (cd chain && cargo build --release -p murimaru-node && cargo build --release -p murimaru-client)
fi
WORK="$(mktemp -d)"
RPC=39944
NODE="ws://127.0.0.1:$RPC"
echo "Work folder: $WORK"

pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; }
trap cleanup EXIT

m() { # m <data> <command…>
  local data="$1"; shift
  "$BIN/murimaru" "$@" --node "$NODE" --data "$WORK/$data"
}
wait_for() { # wait_for <file> <text> <seconds>
  for _ in $(seq "$3"); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 1; done
  echo "\"$2\" did not show up in $1:"; tail -n 20 "$1"; exit 1
}
account() { m "$1" account | awk '/^Account:/ {print $2}'; }
balance() { m "$1" account | sed -n 's/^Balance: //p'; }
private() { m "$1" private | sed -n 's/^Private balance: \(.*\) in .*/\1/p'; }
expect() { # expect <what> <got> <expected>
  if [ "$2" != "$3" ]; then echo "Failed: $1 is \"$2\", \"$3\" was expected"; exit 1; fi
}

"$BIN/murimaru-node" --dev --tmp --rpc-port "$RPC" --listen-addr /ip4/127.0.0.1/tcp/0 \
  --no-prometheus --no-telemetry > "$WORK/node.log" 2>&1 &
pids+=($!)
wait_for "$WORK/node.log" "Imported #1" 60
echo "Chain running."

mkdir -p "$WORK/alice" && echo "//Alice" > "$WORK/alice/account"
m alice send "$(account bob)" --amount "100 MRMR" > /dev/null
m alice send "$(account carol)" --amount "1 MRMR" > /dev/null
echo "Bob and Carol have funded accounts."

# A payment hides among 50 pairs of notes: the reserve needs at least 100.
echo "Bob deposits 112 small notes (seven deposits of 16)..."
for _ in 1 2 3 4 5 6 7; do m bob shield --amount "1.6 MRMR" --split 16 > /dev/null; done
m alice shield --amount "50 MRMR"
m alice private

echo
echo "Carol gives two invoices: one for Alice and one for Bob."
m carol invoice > /dev/null
m carol invoice > /dev/null
ls "$WORK/carol"/invoice-*.txt | sed 's/^/  /'
m alice pay "$WORK/carol/invoice-0.txt" --amount "12 MRMR"
m bob pay "$WORK/carol/invoice-1.txt" --amount "0.15 MRMR"
m carol private

echo
echo "Carol withdraws 5 MRMR to her Terumaru account."
before="$(balance carol)"
m carol unshield --amount "5 MRMR"
after="$(balance carol)"
echo "Carol's public balance: $before -> $after"
m carol private

if [ "${1:-}" = "--check" ]; then
  expect "Alice's private balance" "$(private alice)" "38 MRMR"
  expect "Carol's private balance" "$(private carol)" "7.15 MRMR"
  expect "Bob's private balance" "$(private bob)" "11.05 MRMR"
  # An invoice works once: number 0 was already paid and its key is not used again.
  if m bob pay "$WORK/carol/invoice-0.txt" --amount "0.1 MRMR" > "$WORK/repeated.log" 2>&1; then
    echo "Failed: the same invoice was paid twice"; exit 1
  fi
  grep -q "KeyUsed" "$WORK/repeated.log" || { echo "Failed for another reason:"; cat "$WORK/repeated.log"; exit 1; }
  echo "All good"
fi
