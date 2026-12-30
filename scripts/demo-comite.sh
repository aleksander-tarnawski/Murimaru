#!/usr/bin/env bash
# The relays take over the chain: a bootstrap node (Alice) and six relays, four of them with their own
# node to produce blocks and one slow on purpose. In the first epoch Alice measures them with real traffic;
# when it closes the committee picks them and they take her place. Then everything of Alice's is shut down:
# the chain carries on alone and the relays measure each other. It takes about 9 minutes.
#
# Usage: scripts/demo-comite.sh            leaves the chain running
#        scripts/demo-comite.sh --check    checks that it works and exits
set -euo pipefail
cd "$(dirname "$0")/.."

BIN="${BIN_DIR:-chain/target/release}"
if [ -z "${BIN_DIR:-}" ]; then
  scripts/patches.sh
  (cd chain && cargo build --release -p murimaru-node && cargo build --release -p murimaru-client)
fi
WORK="$(mktemp -d)"
RPC=29950       # Alice; the relays use the next four
P2P=29960
echo "Work folder: $WORK"

pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; wait 2>/dev/null || true; rm -rf "$WORK"/node*/; }
trap cleanup EXIT

m() { # m <node> <data> <command…>
  local node="$1" data="$2"; shift 2
  "$BIN/murimaru" "$@" --node "ws://127.0.0.1:$((RPC + node))" --data "$WORK/$data"
}
node() { # node <number> <options…>
  local i="$1"; shift
  "$BIN/murimaru-node" --chain dev --validator --base-path "$WORK/node$i" --rpc-port $((RPC + i)) \
    --listen-addr "/ip4/127.0.0.1/tcp/$((P2P + i))" --no-prometheus --no-telemetry "$@" > "$WORK/node$i.log" 2>&1 &
  pids+=($!)
}
wait_for() { # wait_for <file> <text> <seconds>
  for _ in $(seq "$3"); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 1; done
  echo "\"$2\" did not show up in $1:"; tail -n 20 "$1"; exit 1
}
status() { m "$1" watch producers; }
number() { status "$1" | sed -n "s/^Block \([0-9]*\), finalized \([0-9]*\)$/\\$2/p"; }

node 0 --alice --node-key 0000000000000000000000000000000000000000000000000000000000000001
alice_node=$!
wait_for "$WORK/node0.log" "Local node identity is" 60
peer="$(sed -n 's/.*Local node identity is: \([A-Za-z0-9]*\).*/\1/p' "$WORK/node0.log" | head -n 1)"
wait_for "$WORK/node0.log" "Imported #1" 60
# Each node gets to know the others through Alice's.
for i in 1 2 3 4; do
  node "$i" --unsafe-force-node-key-generation --bootnodes "/ip4/127.0.0.1/tcp/$P2P/p2p/$peer"
done
for i in 1 2 3 4; do wait_for "$WORK/node$i.log" "Imported #" 90; done
echo "Five nodes running. Alice produces."

mkdir -p "$WORK/alice" && echo "//Alice" > "$WORK/alice/account"
for i in 1 2 3 4 5 6; do
  who="$(m 0 "relay$i" account | awk '/^Account:/ {print $2}')"
  m 0 alice send "$who" --amount "160 MRMR" > /dev/null
done
sleep 12   # let the transfers reach the other nodes
for i in 1 2 3 4; do
  m "$i" "relay$i" relay --listen /ip4/127.0.0.1/tcp/0 --blocks yes --pay-from terumaru > "$WORK/relay$i.log" 2>&1 &
  pids+=($!)
done
# Two more, without their own node: they only carry traffic. Number 6, at 1000 KiB/s at most.
m 1 relay5 relay --listen /ip4/127.0.0.1/tcp/0 --pay-from terumaru > "$WORK/relay5.log" 2>&1 &
pids+=($!)
m 2 relay6 relay --listen /ip4/127.0.0.1/tcp/0 --max-speed 1000 --pay-from terumaru > "$WORK/relay6.log" 2>&1 &
pids+=($!)
for i in 1 2 3 4 5 6; do wait_for "$WORK/relay$i.log" "^Ready" 120; done
echo "Six relays registered, four with block keys in their node."
m 0 alice audit --pay-from terumaru > "$WORK/alice.log" 2>&1 &
alice_audit=$!
pids+=($!)

echo "Waiting for the epoch to close and the committee to pick them (up to 7 minutes)..."
for _ in $(seq 60); do
  now="$(status 1 | sed '/^In the next/,$d')"
  if ! grep -q "bootstrap" <<< "$now" && grep -q "relay" <<< "$now"; then break; fi
  sleep 10
done
grep -q "bootstrap" <<< "$now" && { echo "the relays did not take Alice's place"; status 1; exit 1; }
echo "$now"
echo "Measured by Alice:"
m 1 watch measures

# The change has to be finalized by the old set, that is by Alice, before shutting her down.
handover="$(number 1 1)"
for _ in $(seq 60); do [ "$(number 1 2)" -gt "$handover" ] && break; sleep 3; done
kill "$alice_node" "$alice_audit"
at="$(number 1 1)"
echo "The relays produce. Alice's node shut down at block $at."

if [ "${1:-}" != "--check" ]; then
  echo "The chain carries on without it (Ctrl+C to stop). Node of relay 1: ws://127.0.0.1:$((RPC + 1))"
  while sleep 30; do echo; status 1; m 1 watch measures; done
fi

for _ in $(seq 60); do [ "$(number 1 2)" -ge $((at + 15)) ] && break; sleep 5; done
[ "$(number 1 2)" -ge $((at + 15)) ] || { echo "the chain stopped"; status 1; exit 1; }
echo "ok  15 more blocks, finalized without Alice"
for i in 1 2 3 4; do
  made="$(grep -c "Prepared block for proposing" "$WORK/node$i.log" || true)"
  echo "Relay $i: $made blocks, $(m 1 "relay$i" account | sed -n 's/^Balance: //p')"
  [ "$made" -gt 0 ] || { echo "relay $i did not produce"; exit 1; }
done
echo "ok  all four produce"

echo "Waiting for the relays to measure each other (up to 6 minutes)..."
for _ in $(seq 72); do m 1 watch measures > "$WORK/measures.txt"; grep -q "epoch 1" "$WORK/measures.txt" && break; sleep 5; done
cat "$WORK/measures.txt"
[ "$(grep -c "epoch 1" "$WORK/measures.txt")" -eq 6 ] || { echo "the six were not measured"; cat "$WORK"/relay?.log; exit 1; }
slow="$(sed -n 's/^Relay \(............\).*/\1/p' "$WORK/relay6.log" | head -n 1)"
kib() { sed -n 's/^relay [0-9a-f]*: \([0-9]*\) KiB.*/\1/p'; }
slow_kib="$(grep "$slow" "$WORK/measures.txt" | kib)"
fast_kib="$(grep -v "$slow" "$WORK/measures.txt" | kib | sort -n | sed -n 3p)"
[ "$slow_kib" -gt 0 ] && [ "$slow_kib" -le 1200 ] && [ "$fast_kib" -gt $((2 * slow_kib)) ] \
  || { echo "the slow one gave $slow_kib KiB/s and the others $fast_kib"; exit 1; }
echo "ok  the committee measures without Alice, and the slow relay shows as slow ($slow_kib against $fast_kib KiB/s)"
# Epoch seed: there is an epoch in which the four relay nodes revealed their secret. A commitment sent
# right at the committee change may not get into a block, and then there is nothing to reveal.
both=""
for _ in $(seq 72); do
  for n in $(sed -n 's/.*Revealing the secret for the seed of epoch \([0-9]*\).*/\1/p' "$WORK/node1.log" | sort -u); do
    all=yes
    for i in 2 3 4; do grep -q "Revealing the secret for the seed of epoch $n$" "$WORK/node$i.log" || all=no; done
    [ "$all" = yes ] && both="$n"
  done
  [ -n "$both" ] && break
  sleep 5
done
[ -n "$both" ] || { echo "no epoch has the reveal of all four relays"; grep -h "seed" "$WORK"/node?.log; exit 1; }
echo "ok  the four committee relays commit to and reveal the seed of epoch $both"
kill "${pids[4]}"   # relay 4's node: three of four votes remain
at="$(number 1 1)"
for _ in $(seq 60); do [ "$(number 1 2)" -ge $((at + 8)) ] && break; sleep 5; done
[ "$(number 1 2)" -ge $((at + 8)) ] || { echo "the chain did not hold up without a relay"; status 1; exit 1; }
echo "ok  with a relay down the chain carries on and finalizes"
! grep -h "panicked" "$WORK"/*.log || exit 1
echo "All good."
