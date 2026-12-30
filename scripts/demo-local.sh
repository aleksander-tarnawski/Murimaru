#!/usr/bin/env bash
# Local demo: N relays, a hidden service and a client, in separate processes.
# Usage: scripts/demo-local.sh [N_RELAYS=8] [MESSAGE="hello"]
# Optional variable: ROTATE=<seconds> for the relays to rotate their onion keys.
set -euo pipefail

N="${1:-8}"
MSG="${2:-hello from the client}"
ROTATE="${ROTATE:-0}"
cd "$(dirname "$0")/.."

cargo build --release -p mr-node --bins
BIN="target/release"
WORK="$(mktemp -d)"
DIR="$WORK/directory"      # folder of entries: each relay writes its own file
mkdir -p "$DIR"
echo "Work folder: $WORK"

pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; }
trap cleanup EXIT

for i in $(seq 1 "$N"); do
  PORT=$((9100 + i))
  "$BIN/mr-relay" --listen "/ip4/127.0.0.1/tcp/$PORT" \
    --seed-file "$WORK/relay$i.seed" --directory "$DIR" \
    --entry-out "$DIR/relay$i.entry" --rotate-secs "$ROTATE" \
    > "$WORK/relay$i.out" 2> "$WORK/relay$i.log" &
  pids+=($!)
done

for i in $(seq 1 "$N"); do
  until [ -s "$DIR/relay$i.entry" ]; do sleep 0.2; done
done
echo "$N relays running."
sleep 2   # the relays reread the folder every 500 ms

"$BIN/mr-service" --directory "$DIR" --identity-file "$WORK/service.id" \
  > "$WORK/service.out" 2> "$WORK/service.log" &
pids+=($!)

until grep -q "^Ready" "$WORK/service.out" 2>/dev/null; do
  if ! kill -0 "${pids[-1]}" 2>/dev/null; then
    echo "the service ended too early:"; cat "$WORK/service.out" "$WORK/service.log"; exit 1
  fi
  sleep 0.5
done
cat "$WORK/service.out"
ADDR="$(awk '/^Address:/ {print $2}' "$WORK/service.out")"

echo "--- client ---"
"$BIN/mr-client" --directory "$DIR" --address "$ADDR" --message "$MSG"
