#!/usr/bin/env bash
# The private network and the chain together, on this machine: a development node, six registered relays,
# a named site and a visit that pays each relay with test MRMR. The visit and the site pay from
# Himemaru, as is normal; the relays and the proxy, from their account (--pay-from terumaru).
#
# Usage: scripts/demo-union.sh                  leaves everything running with the proxy and the panel
#        scripts/demo-union.sh --check          checks that it works and exits
#        scripts/demo-union.sh --check --full   also closes the visit's purse and checks that what was
#                                               left goes back to Himemaru (up to 10 more minutes)
set -euo pipefail
cd "$(dirname "$0")/.."

BIN="${BIN_DIR:-chain/target/release}"
if [ -z "${BIN_DIR:-}" ]; then
  scripts/patches.sh
  (cd chain && cargo build --release -p murimaru-node && cargo build --release -p murimaru-client)
fi
WORK="$(mktemp -d)"
RPC=29944
NODE="ws://127.0.0.1:$RPC"
echo "Work folder: $WORK"

pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; }
trap cleanup EXIT

m() { # m <data> <command…>
  local data="$1"; shift
  "$BIN/murimaru" "$@" --node "$NODE" --data "$WORK/$data"
}
bg() { # like m, in the background: bg <data> <log> <command…>
  local data="$1" log="$2"; shift 2
  "$BIN/murimaru" "$@" --node "$NODE" --data "$WORK/$data" > "$WORK/$log" 2>&1 &
  pids+=($!)
}
wait_for() { # wait_for <file> <text> <seconds>
  for _ in $(seq "$3"); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 1; done
  echo "\"$2\" did not show up in $1:"; tail -n 20 "$1"; exit 1
}
account() { m "$1" account | awk '/^Account:/ {print $2}'; }
balance() { m "$1" account | sed -n 's/^Balance: //p'; }

"$BIN/murimaru-node" --dev --tmp --rpc-port "$RPC" --listen-addr /ip4/127.0.0.1/tcp/0 \
  --no-prometheus --no-telemetry > "$WORK/node.log" 2>&1 &
pids+=($!)
wait_for "$WORK/node.log" "Imported #1" 60
echo "Chain running."

# //Alice has the development funds; the others are new accounts.
mkdir -p "$WORK/alice" && echo "//Alice" > "$WORK/alice/account"
for i in 1 2 3 4 5 6; do m alice send "$(account "relay$i")" --amount "160 MRMR" > /dev/null; done
m alice send "$(account site)" --amount "50 MRMR" > /dev/null
m alice send "$(account visitor)" --amount "10 MRMR" > /dev/null
m alice send "$(account proxy)" --amount "10 MRMR" > /dev/null
echo "Accounts funded."

# A private spend hides among 50 pairs of notes: the reserve needs at least 100.
echo "Filling the Himemaru reserve (112 notes) and moving private balance to the visitor and the site..."
for _ in 1 2 3 4 5 6 7; do m alice shield --amount "1.6 MRMR" --split 16 > /dev/null; done
m visitor shield --amount "6 MRMR" --split 4 > /dev/null
m site shield --amount "6 MRMR" --split 4 > /dev/null
private() { m "$1" private | sed -n 's/^Private balance: \(.*\) in .*/\1/p'; }
echo "Private balance: visitor $(private visitor), site $(private site)."

for i in 1 2 3 4 5 6; do
  # Cashing in one credit at a time costs more than it earns: it is so that it shows right away.
  gate=""; [ "$i" = 1 ] && gate="--gateway yes"   # the first one opens the bootstrap gate
  # shellcheck disable=SC2086
  bg "relay$i" "relay$i.log" relay --listen /ip4/127.0.0.1/tcp/0 --redeem-credits 1 --redeem-secs 15 --pay-from terumaru $gate
  last=$!
done
for i in 1 2 3 4 5 6; do wait_for "$WORK/relay$i.log" "^Ready" 90; done
echo "Six relays registered on the chain."

SITE="$WORK/folder"
mkdir -p "$SITE"
cat > "$SITE/index.html" <<'HTML'
<!doctype html><meta charset="utf-8"><title>example.muri</title>
<style>body{background:#101418;color:#e8e6e1;font:18px/1.6 sans-serif;max-width:36rem;margin:4rem auto;padding:0 1rem}</style>
<h1>You reached example.muri</h1>
<p>This page came through six encrypted hops, without knowing who you are and without you knowing where it is.</p>
<p>Every relay on the way got paid in tMRMR.</p>
HTML
head -c 3000000 /dev/urandom > "$SITE/big.bin"   # 3 MB: forces the payments to be renewed

bg site site.log service --folder "$SITE"
wait_for "$WORK/site.log" "^Published" 180
echo "Site published. Registering the name (a good minute)..."
m site name example.muri

if [ "${1:-}" != "--check" ]; then
  echo
  m proxy proxy --pay-from terumaru
  exit 0
fi

before="$(balance visitor)"
m visitor visit example.muri --get / | tee "$WORK/page.txt"
grep -q "You reached example.muri" "$WORK/page.txt"
m visitor visit example.muri --get /big.bin > "$WORK/downloaded.txt"
tail -c 3000000 "$WORK/downloaded.txt" | cmp - "$SITE/big.bin"
echo "ok  page and 3 MB file, identical"
m visitor visit example.muri --get /missing | grep "Status 404" > /dev/null
echo "ok  404"
if m visitor visit nobody.muri --get / 2> "$WORK/nobody.txt"; then echo "an unregistered name answered"; exit 1; fi
grep -q "is not registered" "$WORK/nobody.txt"
echo "ok  unregistered name"
after="$(balance visitor)"
[ "$after" = "$before" ] || { echo "the visitor paid from its account: $before -> $after"; exit 1; }
m visitor channels > "$WORK/visitor-channels.txt"
grep -q "^Purse [0-9]*, funded from Himemaru" "$WORK/visitor-channels.txt"
grep -q "^The account has no open channels" "$WORK/visitor-channels.txt"
[ "$(grep -c "^Channel .* of the purse" "$WORK/visitor-channels.txt")" -ge 6 ] \
  || { echo "the purse did not open the channels:"; cat "$WORK/visitor-channels.txt"; exit 1; }
echo "ok  the visitor paid the relays from Himemaru: its account does not show up ($after)"

# Reaching the chain without touching the node: through a relay's gate and then through the node's site.
grep -A1 "^Bootstrap gate open" "$WORK/relay1.log" | grep "^relay " > "$WORK/bootstrap"
m alice send "$(account node-site)" --amount "20 MRMR" > /dev/null
m node-site shield --amount "6 MRMR" --split 4 > /dev/null
bg node-site node-site.log service --node-rpc yes
wait_for "$WORK/node-site.log" "^Published" 180
ADDR="$(sed -n 's/^Address: //p' "$WORK/node-site.log" | head -1)"
m alice send "$(account remote)" --amount "20 MRMR" > /dev/null
m remote shield --amount "6 MRMR" --split 4 > /dev/null
# From here on, "remote" does not use the node's address at all.
r() { "$BIN/murimaru" "$@" --node "$ADDR" --bootstrap "$WORK/bootstrap" --data "$WORK/remote"; }
start=$SECONDS
r private > "$WORK/remote-balance.txt" 2>&1 || { cat "$WORK/remote-balance.txt"; exit 1; }
grep -q "^Reached the chain through the gate" "$WORK/remote-balance.txt"
grep -q "^Connected to the chain through the Murimaru network" "$WORK/remote-balance.txt"
grep "^Private balance" "$WORK/remote-balance.txt"
echo "ok  without access to the node: bootstrap gate, access purse and node site, in $((SECONDS - start)) s"
before_v="$(balance visitor)"
r send "$(account visitor)" --amount "1 MRMR" > "$WORK/remote-send.txt" 2>&1 || { cat "$WORK/remote-send.txt"; exit 1; }
[ "$(balance visitor)" != "$before_v" ] || { echo "the transfer through the network did not arrive"; exit 1; }
echo "ok  a transfer signed and sent through the network, without direct access to the node"
r visit example.muri --get / > "$WORK/remote-visit.txt" 2>&1 || { cat "$WORK/remote-visit.txt"; exit 1; }
grep -q "You reached example.muri" "$WORK/remote-visit.txt"
echo "ok  and the visit to example.muri, with the purse opened through the network"
sleep 40
paid=0
for i in 1 2 3 4 5 6; do
  echo "Relay $i: $(balance "relay$i"); $(grep -c '^Cashed in' "$WORK/relay$i.log" || true) cash-ins"
  grep -q "^Cashed in" "$WORK/relay$i.log" && paid=$((paid + 1))
done
[ "$paid" -ge 5 ] || { echo "only $paid relays got paid"; exit 1; }
kill "$last"
m alice send "$(account newcomer)" --amount "5 MRMR" > /dev/null
sleep 20   # the site rebuilds what went through the stopped relay
start=$SECONDS
# Without private balance, asking for Himemaru does not pay from the account: it says so and charges nothing.
if m newcomer visit example.muri --get / > "$WORK/newcomer-no-notes.txt" 2>&1; then
  echo "a visit without private balance got through anyway"; exit 1
fi
grep -q "pay from the account with --pay-from terumaru" "$WORK/newcomer-no-notes.txt"
echo "ok  without private balance it does not pay from the account unless asked"
start=$SECONDS
m newcomer visit example.muri --get / --pay-from terumaru | grep "Status 200" > /dev/null
echo "ok  with a relay down, someone else gets through in $((SECONDS - start)) s, paying from their account"
m newcomer channels --close yes | grep "close requested" > /dev/null
m visitor channels --close yes | grep "close requested" > /dev/null
echo "ok  channel close requested, for the account and for the purse"
# And the same from a browser, through the proxy. Separate ports, in case one is running.
if command -v curl > /dev/null; then
  bg proxy proxy.log proxy --port 24321 --panel-port 23210 --pay-from terumaru
  wait_for "$WORK/proxy.log" "^Panel at" 30
  curl -s -x http://127.0.0.1:24321 http://example.muri/ | grep -q "You reached example.muri"
  echo "ok  the browser reaches the site through the proxy"
  curl -s -x http://127.0.0.1:24321 http://example.com/ | grep -q "has no exit nodes"
  curl -s -x http://127.0.0.1:24321 http://example.muri.com/ | grep -q "has no exit nodes"
  echo "ok  there is no way out to the internet"
  curl -s http://127.0.0.1:23210/sites | grep -q "example.muri"
  curl -s "http://127.0.0.1:23210/sites?lang=es" | grep -q "camino de seis saltos"
  curl -s -o /dev/null -w "%{http_code}" -H "Sec-Fetch-Site: cross-site" http://127.0.0.1:23210/ | grep -q 403
  echo "ok  the panel shows the visit and cannot be read from a web page"
fi

if [ "${2:-}" = "--full" ]; then
  echo "Waiting until the purse's channels can be closed (two epochs)..."
  held="$(private visitor)"
  for _ in $(seq 120); do
    m visitor channels --close yes > "$WORK/close.txt"
    grep -q "^Purse .* closed" "$WORK/close.txt" && break
    sleep 10
  done
  cat "$WORK/close.txt"
  grep -q "^Purse .* closed" "$WORK/close.txt" || { echo "the purse did not close"; exit 1; }
  back="$(private visitor)"
  [ "$back" != "$held" ] || { echo "what was in the purse did not go back to Himemaru ($held)"; exit 1; }
  echo "ok  the purse closed and what it held went back to Himemaru: $held -> $back"
fi

! grep -h "refused\|panicked" "$WORK"/*.log || exit 1
echo "All good."
