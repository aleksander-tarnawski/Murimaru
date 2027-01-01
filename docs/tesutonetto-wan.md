# Join TesutonettoWAN, the Murimaru test network

Murimaru is a layer-1 blockchain where relays earn coins by carrying traffic for a private onion network
with no exit nodes (Proof of Bandwidth). Every public-key algorithm in it is hybrid or post-quantum:
accounts sign with Ed25519 and ML-DSA-44, circuits use X25519 and ML-KEM-768, and the links between nodes use
X25519MLKEM768 plus an ML-DSA-44 signature.

**TesutonettoWAN** is the first public test network. Its coin, **tMRMR1**, is worth nothing.

- **It starts over every 8 days**, at 00:00 UTC. Each round is a new chain with a new genesis. Balances, relays
  and names do not carry over. Your node and your relay move to the next round on their own; your keys stay
  the same.
- One server produces the blocks until 5 relays with their own node have registered. From then on, the relays'
  committee does.
- Nothing here has been audited yet. Do not reuse keys or passwords from anywhere else.

Website: https://www.murimaru.xyz/ · Faucet: https://faucet.murimaru.xyz/ · Explorer: https://explorer.murimaru.xyz/ ·
Code: https://github.com/aleksander-tarnawski/Murimaru

## What you need

- Linux on x86_64 (any distribution: the programs are static), 2 CPU cores, 2 GB of RAM, 5 GB of disk.
- For a relay: a public IP address and one open TCP port. Opening the node's port (30333) helps the network too.

## 1. Download

**Use the published programs, do not build your own.** The genesis of each round includes the compiled
runtime, and a build made with another Rust version gives a different genesis: your node would end up alone
on its own chain.

```sh
mkdir -p ~/murimaru && cd ~/murimaru
base=https://github.com/aleksander-tarnawski/Murimaru/releases/latest/download
curl -LO $base/murimaru-node -LO $base/murimaru -LO $base/tesutonetto-wan.json -LO $base/SHA256SUMS
sha256sum -c SHA256SUMS
chmod +x murimaru-node murimaru
```

`sha256sum -c` has to say `OK` for the three files.

## 2. Run a node

```sh
./murimaru-node key generate-node-key --file ~/murimaru/node-key
./murimaru-node --chain tesutonetto-wan=$HOME/murimaru/tesutonetto-wan.json \
  --base-path ~/murimaru/node \
  --node-key-file ~/murimaru/node-key \
  --listen-addr /ip4/0.0.0.0/tcp/30333 \
  --disable-log-color
```

- `--listen-addr` is required: without it the node tries to open WebRTC, which Murimaru refuses (its DTLS is
  classical), and stops.
- Keep the same `--node-key-file` forever: it is your node's identity across rounds.
- At start-up the node prints its **Hybrid node identifier**. Other nodes remember it the first time they see
  you and refuse you if it ever changes.
- You should see `TesutonettoWAN round N`, then `1 peers` and the block number climbing as it syncs.
- When a round ends, the node starts the next one by itself.

## 3. Get test coins

```sh
./murimaru address --data ~/murimaru/wallet
```

This creates your account (file `~/murimaru/wallet/account`: keep it, it holds your keys) and shows your
address; use the one that starts with `tT`. Paste it into the faucet, https://faucet.murimaru.xyz/: you get
20 tMRMR1, once per day. After each new round, ask again: balances start from zero.

Address and balance:

```sh
./murimaru account --data ~/murimaru/wallet
```

It uses your node if it is running on this machine; if not, it reaches TesutonettoWAN through the Murimaru
network by itself (through a bootstrap gate, which sees your IP). Without `--data`, the account lives in
`~/.murimaru`, so on a laptop `murimaru account` and `murimaru send tT… --amount "5 tMRMR1"` are enough.

## 4. Run a relay

```sh
./murimaru relay --data ~/murimaru/wallet \
  --listen /ip4/0.0.0.0/tcp/9101 \
  --advertise /ip4/<your public IP>/tcp/9101
```

It registers your relay with a bond of 15 tMRMR1 and starts carrying traffic. When a new round starts, it
starts again by itself; if your balance in the new round is still zero, ask the faucet and start it again.

**Produce blocks too** (this is how the network stops depending on one server): start the node with
`--validator --keystore-path ~/murimaru/keys` as well, and the relay with `--blocks yes`. If the committee picks
your relay, its node produces and votes. Never run two nodes with the same keys: that is double signing, and it
costs 20 % of the bond.

**Open a gate too** (this is how people without a node reach the chain): add `--gateway yes` to the relay. It
lets clients through a one-hop circuit to your node's RPC, without charging. The faucet checks every few
minutes which gates open and lists them, signed, in `gates.txt`; `murimaru` then uses yours with no new build
(DECISIONS B108). The gate sees the IP of whoever comes in through it, like a Tor guard. Clients compare what
several gates say about the chain, so a gate that lies is caught.

## 5. Keep them running

### systemd (Debian, Ubuntu, Fedora, Arch…)

Put the programs in `/usr/local/bin` and the data in `/var/lib/murimaru`, owned by a user `murimaru`.

`/etc/systemd/system/murimaru-node.service`:

```ini
[Unit]
Description=Murimaru node (TesutonettoWAN)
After=network-online.target
Wants=network-online.target

[Service]
User=murimaru
LimitNOFILE=10000
ExecStart=/usr/local/bin/murimaru-node --chain tesutonetto-wan=/var/lib/murimaru/tesutonetto-wan.json --base-path /var/lib/murimaru/node --node-key-file /var/lib/murimaru/node-key --listen-addr /ip4/0.0.0.0/tcp/30333 --disable-log-color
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
Requires=murimaru-node.service

[Service]
User=murimaru
ExecStart=/usr/local/bin/murimaru relay --data /var/lib/murimaru/wallet --listen /ip4/0.0.0.0/tcp/9101 --advertise /ip4/<your public IP>/tcp/9101
Restart=always
RestartSec=30

[Install]
WantedBy=multi-user.target
```

Then `systemctl enable --now murimaru-node murimaru-relay`.

### OpenRC (Alpine)

The repository has ready-made services in `scripts/alpine/`; see `scripts/alpine/README.md`.

### Old rounds

Every round has its own folder under `node/chains/` (`tesutonetto_wan_r1`, `_r2`…) and old ones are not
deleted. Once a round is over its folder is useless; delete it, or use `scripts/alpine/murimaru-rounds`, which
keeps only the newest.

## Reporting problems

Tell us what you ran, what you expected and the last lines of the log (`journalctl -u murimaru-node -n 50`, or
`/var/log/murimaru/node.log` on Alpine). Never share the files in `wallet/`, `keys/` or `node-key`.
