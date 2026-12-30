# Join TesutonettoWAN, the Murimaru test network

Murimaru is a layer-1 blockchain where relays earn coins by carrying traffic for a private onion network
with no exit nodes (Proof of Bandwidth). Every public-key algorithm in it is hybrid or post-quantum:
accounts sign with Ed25519 and ML-DSA-44, circuits use X25519 and ML-KEM-768, and the links between nodes use
X25519MLKEM768 plus an ML-DSA-44 signature.

**TesutonettoWAN** is the first public test network. Its coin, **tMRMR1**, is worth nothing.

- **It starts over every 8 days.** Each round is a new chain with a new genesis. Balances, relays and names
  do not carry over. Your node and your relay move to the next round on their own; your keys stay the same.
- One server produces the blocks until 5 relays have registered. From then on, the relays' committee does.
- Nothing here has been audited yet. Do not reuse keys or passwords from anywhere else.

Website: https://www.murimaru.xyz/

## What you need

- Linux or macOS, 2 CPU cores, 4 GB of RAM, 20 GB of disk.
- A public IP address and one open TCP port for the relay. The node's own port helps the network too.
- To build: Rust (stable), `clang`, `protoc`, `patch` and the `wasm32v1-none` target
  (`rustup target add wasm32v1-none`).

## 1. Build

```sh
git clone <repository> murimaru && cd murimaru
scripts/patches.sh            # once: prepares the patched network library (chain/vendor/)
cd chain
cargo build --release -p murimaru-node -p murimaru-client
```

The first build takes a while. The programs end up in `chain/target/release/` (`murimaru-node`,
`murimaru`).

## 2. Run a node

```sh
mkdir -p ~/murimaru
murimaru-node key generate-node-key --file ~/murimaru/node-key
murimaru-node --chain tesutonetto-wan \
  --base-path ~/murimaru/node \
  --node-key-file ~/murimaru/node-key \
  --listen-addr /ip4/0.0.0.0/tcp/30333
```

- Keep the same `--node-key-file` forever: it is your node's identity across rounds.
- At start-up the node prints its **Hybrid node identifier**. Other nodes remember it the first time they see
  you and refuse you if it ever changes.
- When a round ends, the node starts the next one by itself.

## 3. Get test coins

```sh
murimaru address --data ~/murimaru/wallet
```

This creates your account (file `~/murimaru/wallet/account`: keep it, it holds your keys) and shows your
address; use the one that starts with `tT`. `murimaru account --data ~/murimaru/wallet` shows the balance. Paste it into the faucet: **<faucet address>**. You get 20 tMRMR1, once per
day. After each new round, ask again: balances start from zero.

## 4. Run a relay

```sh
murimaru relay --data ~/murimaru/wallet \
  --listen /ip4/0.0.0.0/tcp/9101 \
  --advertise /ip4/<your public IP>/tcp/9101
```

It registers your relay with a bond of 15 tMRMR1 and starts carrying traffic. When a new round starts, it
starts again by itself; if your balance in the new round is still zero, ask the faucet and start it again.

Optional: `--blocks yes` lets your relay produce blocks if the committee picks it. Then the node must be yours
and started with `--validator --keystore-path ~/murimaru/keys`.

## 5. Keep them running (systemd)

`/etc/systemd/system/murimaru-node.service`:

```ini
[Unit]
Description=Murimaru node (TesutonettoWAN)
After=network-online.target

[Service]
User=murimaru
ExecStart=/usr/local/bin/murimaru-node --chain tesutonetto-wan --base-path /var/lib/murimaru/node --node-key-file /var/lib/murimaru/node-key --listen-addr /ip4/0.0.0.0/tcp/30333
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

`/etc/systemd/system/murimaru-relay.service`:

```ini
[Unit]
Description=Murimaru relay (TesutonettoWAN)
After=murimaru-node.service

[Service]
User=murimaru
ExecStart=/usr/local/bin/murimaru relay --data /var/lib/murimaru/wallet --listen /ip4/0.0.0.0/tcp/9101 --advertise /ip4/<your public IP>/tcp/9101
Restart=always
RestartSec=30

[Install]
WantedBy=multi-user.target
```

Then `systemctl enable --now murimaru-node murimaru-relay`.

## Reporting problems

Tell us what you ran, what you expected and the last lines of the log
(`journalctl -u murimaru-node -n 50`). Never share the files in `wallet/`, `keys/` or `node-key`.
