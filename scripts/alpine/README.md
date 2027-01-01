# OpenRC services for Alpine

Services for the node, the relay, the test faucet and the block explorer, plus daily cleanup of finished rounds and log rotation.
They assume this layout (change `MURIMARU_DIR` in `/etc/conf.d/` if yours is different):

```
/root/MurimaruNODE/
  murimaru-node, murimaru, tesutonetto-wan.json
  data/node-key        node identity
  data/keys/           block key (only the server that produces blocks)
  data/admin/          faucet account (only the faucet)
  data/relay/          relay account (only a relay)
  node/                chain data, one folder per round
```

## Install

From the repository, as root:

```sh
cd scripts/alpine
install -m 755 murimaru-node murimaru-faucet murimaru-relay murimaru-explorer /etc/init.d/
install -m 644 murimaru-node.confd   /etc/conf.d/murimaru-node
install -m 644 murimaru-faucet.confd /etc/conf.d/murimaru-faucet
install -m 644 murimaru-explorer.confd /etc/conf.d/murimaru-explorer
install -m 644 murimaru-relay.confd  /etc/conf.d/murimaru-relay
install -m 755 murimaru-rounds /etc/periodic/daily/murimaru-rounds
apk add logrotate
install -m 644 murimaru.logrotate /etc/logrotate.d/murimaru
rc-update add crond default && rc-service crond start
```

Edit `/etc/conf.d/murimaru-node` (name, port and, on the server that produces blocks,
`NODE_EXTRA="--validator --keystore-path /root/MurimaruNODE/data/keys"`), then:

```sh
rc-update add murimaru-node default
rc-service murimaru-node start
```

The faucet, the relay and the explorer the same way (`murimaru-faucet`, `murimaru-relay`, `murimaru-explorer`),
each only where it belongs. The explorer keeps a throwaway account in `data/explorer/` (it never signs anything).

## Use

```sh
rc-service murimaru-node status
tail -f /var/log/murimaru/node.log
rc-service murimaru-node restart
```

`supervise-daemon` starts a service again if it stops. When a round ends the node restarts itself on the next one,
and the faucet and the relay follow it.
