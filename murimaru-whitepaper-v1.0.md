# Murimaru ($MRMR)

**Whitepaper 1.0**

*A layer-1 blockchain for private routing, secured by Proof of Bandwidth and post-quantum by rule*

December 2026

---

## Changes from earlier versions

Version 0.4 was a design proposal; version 1.0 describes the system that is built. Everything here is either
implemented in the reference code or marked as missing. Every number comes from the code (`mr-chain/src/params.rs`,
the runtime, the network crates) or from the decision log (`DECISIONS.md`, cited as "B" plus a number). The main
differences from v0.4:

- **Supply** is 21,400,000 MRMR (was 2,140,000), with 8 decimals and a smallest unit called the *valenaru* (val).
- **Post-quantum rule.** No public-key operation is classical alone: accounts, relays, links and the chain's own
  peer-to-peer network are hybrid; consensus, vouchers, services and the private layer are post-quantum only.
- **Consensus** is Aura plus checkpoint finality (Casper FFG style), all signed with ML-DSA-44, instead of a VRF
  with BFT finality. There is no mature post-quantum VRF.
- **Measurement** is done by the whole committee with sealed votes and a median, not by a VRF-drawn group, and
  the committee is elected by measured capacity, not by paid traffic.
- **Payments.** Bandwidth is paid through per-relay payment channels funded, by default, from **Himemaru**, a
  private layer built on MatRiCT+ (lattice-based), instead of blind-signature credits based on pairings, which
  are not post-quantum.
- **Cells** are 1,344 bytes with wide-block encryption and a per-hop MAC chain against tagging.
- **Public testnet:** TesutonettoWAN, restarting every 8 days.

## 1. Summary

Murimaru is a layer-1 blockchain built from scratch that does two jobs at once. It is a public ledger for its
coin, **$MRMR**, with a fixed maximum supply of **21,400,000**. And it is the backbone of a private onion network
cut off from the ordinary internet: the network has **no exit nodes**, so traffic always starts and ends inside it.

The work that secures the chain is work that serves the network. Instead of burning electricity (proof of work) or
locking capital that does nothing else (proof of stake), relays earn rewards, and the right to produce blocks, by
**carrying real, encrypted traffic that someone paid for**, and by being measured to carry it well. This is
**Proof of Bandwidth (PoB)**.

On that network a hidden service can be reached in two ways:

- **Cryptographic addresses** (`.muri32` / `.maru32`): 56 characters derived from a post-quantum key. Free, with
  nothing registered on the chain, like Tor's `.onion` or I2P's `.b32.i2p`.
- **Readable names** (`.muri` / `.maru`): registered on the chain by paying MRMR, partly burned, and pointing to a
  cryptographic address.

Money comes in two layers. **Terumaru** is the public ledger: balances and transfers are visible. **Himemaru** is
an optional private layer, like MWEB on Litecoin: balances and payments are hidden, and by default relays are paid
from it, so the chain does not see who browses.

One rule runs through the whole design: **no classical public-key cryptography on its own**. Every key exchange and
every signature is either hybrid (classical plus post-quantum, so an attacker must break both) or post-quantum
only. Symmetric primitives (BLAKE3, SHA3, ChaCha20) stay as they are: a quantum computer only halves their
security.

This document describes the architecture, the economics and, explicitly, the known limits. Parameters marked
provisional are starting values to be calibrated on the testnet.

## 2. Goals and non-goals

**Goals**

- A private multi-hop network whose operators are paid for carrying real traffic.
- A consensus in which the power to produce blocks follows verified bandwidth, not only capital or computing
  hardware.
- Complete isolation: no exit nodes, no bridge to the public internet.
- Free, self-certifying service addresses, and a censorship-resistant name system on the chain.
- Cryptography that resists a future quantum computer today, not after a migration.
- A private payment layer that hides both balances and transactions, and is optional.

**Non-goals**

- A general-purpose smart contract platform.
- Anonymity against a global adversary watching the whole network (a known limit of every low-latency network;
  section 12).
- Acting as a proxy to the public internet.

## 3. Architecture overview

The system has four roles:

1. **Clients** browse, publish and use services. They pay relays for the traffic they cause.
2. **Relays** forward encrypted cells, store service descriptors and get paid for it. They post a bond. There can
   be thousands.
3. **The committee**: up to 100 relays elected each epoch by measured capacity. Its members produce blocks, vote on
   finality, measure every other relay and contribute to the epoch's random seed.
4. **Sites** (hidden services) publish encrypted descriptors and accept visitors. A site is also a client: it pays
   its half of each visit.

A relay earns from traffic whether or not it is on the committee; a committee seat adds block rewards and fees.
That keeps the bar to become a relay low, while the security of consensus rests on a bounded, well-paid committee.

The chain replaces Tor's directory authorities: the set of active relays, their keys, their contact details and
their scores live in the chain's state.

The reference implementation is written in Rust. The chain uses Substrate (Polkadot SDK) with Murimaru's own
pallets; the private network uses `libp2p` for transport, with its own onion layer on top. The pure chain logic
(`mr-chain`) has no Substrate dependency, no `std` and no floating point: the pallets only provide storage and
money around it, and an economic simulator uses the very same code.

## 4. The network: a hidden network with no exit

### 4.1 Links between neighbours

Two neighbours talk over TCP with **TLS 1.3 using the hybrid key exchange X25519MLKEM768**
(`draft-ietf-tls-ecdhe-mlkem`, group 0x11EC), multiplexed with Yamux. The secret is the concatenation of the
ML-KEM-768 and X25519 secrets, so recorded traffic stays unreadable unless both are broken. A peer that only offers
classical groups gets no link (B97).

Each link is also **authenticated with ML-DSA-44**. The TLS certificate proves the Ed25519 key behind the libp2p
`PeerId`; after the handshake, each side sends its ML-DSA-44 key and a signature over 32 bytes exported from that
very session (`EXPORTER-murimaru-link-v1`), with its role (caller or called) inside what is signed. The Ed25519 and
ML-DSA keys together form the relay's identifier, which the chain registered with both signatures (section 4.6); if
the neighbour is a known relay it must present exactly that identifier, or the link is cut. Impersonating a relay
requires breaking Ed25519 **and** ML-DSA-44 (B100).

On a link, cells travel inside **frames**: one direction byte (`Forward` or `Backward`) followed by the cell. There
is one unidirectional stream per neighbour and direction (protocol `/murimaru/cell/2`); answering someone who called
reuses their connection, without needing their address.

### 4.2 Cells and circuits

Circuits are **telescoping**, like Tor's: the client extends the circuit one hop at a time, negotiating keys with
each relay. This gives low latency, two-way traffic and streams, which a Sphinx-style mix network does not.

- **Cells have a fixed size of 1,344 bytes**, with 1,262 bytes of payload, so their size says nothing.
- **Circuit handshake:** hybrid **X25519 + ML-KEM-768**. The client's message carries the relay's onion key epoch
  (4 bytes) and takes 1,124 bytes; the epoch enters the transcript, so a key from another epoch does not work. The
  handshake stays hybrid by decision: it holds as long as either part stands, and going post-quantum only would save
  about 32 bytes (B94). X25519 also provides the only forward secrecy available.
- **Onion keys rotate** every 24 hours, deterministically from the relay's seed and the epoch, so a relay keeps its
  keys across restarts without storing them. The current and the previous epoch are accepted; rotation does not
  touch circuits already built. Secrets are wiped from memory when dropped (`zeroize`), as a reasonable effort.
- A relay identifies circuits by (previous link, circuit identifier) and assigns the identifiers towards the next
  hop itself. Cells coming back are accepted only from the circuit's real next hop.
- If a link drops, the circuits through it are closed on both sides, and the client avoids that relay for 10
  minutes.

### 4.3 Against tagging: wide block and per-hop MAC chain

In a *tagging* attack, a malicious relay alters a cell and an accomplice further along the circuit recognises the
alteration, linking the two ends. Murimaru uses both known defences together, as in Sphinx (B96):

- **Wide-block encryption.** The content of each cell is encrypted per hop with LIONESS (Anderson and Biham), using
  BLAKE3 as stream cipher and hash. Changing a single bit turns everything the next hop sees into noise: an
  accomplice can neither undo the mark nor recognise it.
- **MAC chain.** Each cell carries 4 tag slots of 16 bytes. Going forward, each hop decrypts its slots, checks the
  first one (its tag, which covers the content and the remaining slots), shifts the rest and appends padding of its
  own; the client builds the slots knowing that padding. Each tag depends on the previous one in the same layer, so
  a cell that was altered, replayed or reordered is caught by the next honest hop, which closes the circuit both
  ways. Going backward, each hop puts its tag first and the circuit's originator checks it.
- **Slots permuted per hop** with an 8-round Feistel network keyed by position and counter: a marked slot comes out
  random after one honest hop, and the destination cannot tell how many hops there were.

A cell crosses at most 4 encryption layers, so a circuit has at most 3 hops plus the end-to-end layer. What remains,
as in any such network, is that a relay can drop or delay a circuit and another can notice the timing.

### 4.4 No exit nodes

All traffic starts and ends inside Murimaru. Consequences:

- A relay operator **never** sends traffic to the public internet, which removes the best-known source of abuse
  complaints against Tor exit relays.
- Content is encrypted end to end between client and service; relays only see opaque cells.
- There is no bridge to external systems to defend.

The local proxy enforces it on the user's machine: any address that is not `.muri`, `.maru` or `.muri32` /
`.maru32` is refused before it leaves the computer (section 9). This reduces the operator's legal risk but does not
remove it (section 13).

### 4.5 Hidden services

Services use **introduction points and rendezvous points**, as in Tor's onion services v3: neither side learns where
the other is.

1. The service picks introduction points and registers a **secret token** at each one, over its own circuit. The
   relay indexes by token, so it does not know which service it serves, and nobody who has not read the descriptor
   can take or use that spot.
2. The service publishes a **descriptor** (section 4.8) listing its introduction points with their tokens and its
   onion keys for the end-to-end handshake.
3. A client finds the descriptor, builds a circuit to a **rendezvous point** and registers a cookie there.
4. The client sends `INTRODUCE1` through an introduction point. It encrypts the rendezvous point and cookie with
   single-use keys derived from X25519 and ML-KEM-768 secrets, without waiting for an answer; it is 1,236 bytes.
5. The service decrypts it, builds a circuit to the rendezvous point and answers there. The rendezvous point
   **splices** the two circuits and only knows its own layer.
6. The end-to-end keys are added to each circuit as a **fourth hop**; the service uses the roles reversed.

Client and service are separated by six hops. Each side pays for its own half (section 6.3); because the site pays
too, it accepts at most 64 visitors at a time. A site sends at most 256 unconfirmed cells, so the visitor's relays
never carry more than was paid for.

### 4.6 Relay identity and the directory

A relay's identifier is

```
relay_id = SHA3-256("murimaru-relay-v1" ‖ ed25519(32) ‖ ml_dsa_44(1312))
```

The Ed25519 key is the same one behind its libp2p `PeerId`. To register on the chain, the relay signs with **both**
keys a message that fixes the chain (genesis hash) and the account that holds it: nobody can register someone else's
relay or reuse its proof (B39).

Each relay then publishes on the chain its network address, its key epoch and its **whole** onion keys (1,216
bytes), not just a hash: asking a third party for the keys would reveal where a circuit is about to go. Only the
holder can publish, the epoch never goes backwards, and everything is erased with the relay (B51).

### 4.7 Cryptographic addresses (.muri32 and .maru32)

A service can exist **with no name at all**, reached directly through its key. These addresses are free because they
never touch the chain.

**Why a hash.** A post-quantum public key does not fit in 56 characters: an ML-DSA-44 key is 1,312 bytes, while 56
base32 characters hold 35 bytes. So the address is the **hash of the public key**, in the style of I2P. The client
takes the full key from the descriptor and checks that its hash matches the address.

```
hash     = SHA3-256("murimaru-addr-v1" ‖ version ‖ public_key)
checksum = SHA3-256("murimaru-checksum" ‖ hash ‖ version)[0..2]
address  = base32(hash ‖ checksum ‖ version)      // 32 + 2 + 1 = 35 bytes -> 56 characters
```

**Ending in "t".** With 35 bytes, the last character encodes the 5 low bits of the version byte. Murimaru fixes them
to `10011`, which is "t" in base32 (Tor v3 addresses end in "d"). The **3 high bits** name the signature scheme:
`0x13` is scheme 0, ML-DSA-44; the other seven values are reserved and all end in "t". Unknown schemes are refused.

**Suffixes.** `<56 characters>.muri32` and `<56 characters>.maru32` are exact synonyms: the identity is the block of
56 characters. Input is case-insensitive and the canonical form is the 56 characters in lower case, with no suffix.

The checksum only catches typing mistakes. An attacker can grind keys until an address *looks like* another one in
its first and last characters, as with onion addresses; clients show the full address, and registered names are the
recommended public face of a site. Service identities are post-quantum only.

### 4.8 The descriptor store

Finding a service needs a distributed directory. Murimaru needs no Kademlia, because the chain already lists the
relays:

- **Where a descriptor lives:** at a position on a ring, `BLAKE3("murimaru-ring" ‖ address_hash ‖ epoch)`. Relay
  positions are `BLAKE3("murimaru-relay-ring" ‖ relay_id ‖ epoch ‖ epoch_seed)`. The responsible relays are the
  next ones on the ring after the descriptor's position, wrapping around. Because the **epoch seed** is unknown until
  shortly before the epoch (section 5.7), nobody can manufacture relay identities that land next to a target
  service in advance.
- **How it is fetched:** the client computes the position from the address, works out the responsible relays from
  the chain's state, and asks them through a circuit.
- **Content:** version, revision counter, validity window (at most 4 epochs), up to 8 introduction points with their
  tokens, the service's X25519 and ML-KEM-768 onion keys, its full ML-DSA-44 key and the signature. Signed part:
  3,066 bytes; with the signature, 5,486 bytes, **always the same length**, so it does not reveal how many
  introduction points there are. The signature covers `"murimaru-descriptor-v1" ‖ content`.
- **Privacy:** the descriptor is encrypted with a key derived from the address and the epoch (`BLAKE3 derive_key`)
  plus a fresh random salt per publication. The stored blob is 5,518 bytes. Whoever knows the address can decrypt it
  (as in Tor v3); the relays that store it do not know the address.
- **Transport:** a blob does not fit in a cell, so publishing takes 5 cells and fetching all replicas of a position
  about 20, with the commands `DirPut`, `DirGet`, `DirChunk` and `DirAck`.
- **Limits:** a relay keeps at most 4 descriptors per position and 4,096 positions, dropping the oldest. The
  reference client publishes to 3 relays per epoch and asks them all, keeping the valid descriptor with the highest
  revision.

**Open problems.** Tor v3's algebraic key blinding does not carry over to lattice signatures, so directory privacy
rests on the epoch-dependent position and the encryption. And since the signature is inside the encrypted blob, a
relay cannot check that whoever publishes owns the service: with no publication cost, someone who knows an address
can flood its position and push the real descriptor out. The test
`known_limitation_flooding_a_position_evicts_the_real_descriptor` demonstrates it; publication credits will reverse
it (section 14).

## 5. The chain

### 5.1 Blocks, epochs and sessions

- **Blocks** every 6 seconds.
- **Epochs** of 14,400 blocks: one day. Rewards, measurements, the committee election and the epoch seed all work
  per epoch.
- **Sessions** of 600 blocks: one hour. The producer set is announced one session ahead, so a committee change
  takes effect within one to two hours.
- Development networks use 50-block epochs; the network kind (main, test, development) is written in the genesis
  and the runtime takes its parameters from it (B102).

### 5.2 Accounts and addresses

Accounts sign with **Ed25519 and ML-DSA-44 together**, and each signature is checked on its own: a quantum
computer is not enough to spend, and if ML-DSA turned out to be flawed, Ed25519 still stands (B79).

```
account   = SHA3-256("murimaru-account-v1" ‖ ed25519(32) ‖ ml_dsa_44(1312))
signature = scheme(1) ‖ keys ‖ ed25519_signature(64) ‖ ml_dsa_44_signature(2420)
```

Because the account is a hash, every transaction carries both public keys with the signature: 3,829 bytes. The
first byte names the scheme (0 today), which leaves room to move to another scheme without changing format.
Verification takes about 0.6 ms inside the runtime, and the fee covers it.

Addresses have their own format rather than SS58:

```
address  = prefix ‖ base32(account ‖ checksum(2) ‖ version(1))
checksum = SHA3-256("murimaru-account-checksum" ‖ account ‖ version)[0..2]
```

`T…` (version 1) is a Terumaru account on the main network, and `tT…` (version 2) on test networks. `H…` and
`tH…` are Himemaru invoices (section 7). The version is inside the checksum, so an address with its prefix changed
fails, and since base32 ignores case the network can also be told by length: 57 characters on the main network, 58
on test networks. For tools of the Substrate ecosystem, Murimaru uses SS58 network prefix 214 (B95).

The smallest unit is the **valenaru**, written **val**: 1 val = 0.00000001 MRMR (8 decimals).

### 5.3 The committee

At the close of each epoch the chain elects a **committee** of up to 100 relays (provisional), ranked by the weight
of section 6.6 computed with the **capacity measured by probes**, not with paid traffic. With paid traffic a relay
could buy a seat with self-traffic: in a simulated network of 151 equal relays and a committee of 100, moving 5 %
more than the rest bought a seat worth about nine times its cost (B27).

A relay can only serve if it registered **block keys**: an ML-DSA-44 key created in its own node and never leaving
it, distinct from the relay's keys and from the account's. One account may hold several relays.

### 5.4 Block production

Blocks are produced with **Aura**: one producer per 6-second slot, in an order shuffled at the start of every
session. There is no post-quantum VRF mature enough to hide who is next, so the next producer is known in advance
and easier to target with a denial of service; this is an accepted cost of the post-quantum rule (B87).

Every block is sealed with the producer's ML-DSA-44 block key. A seal is 2,420 bytes, about 36 MB per day. Fees go
to the holder of the relay that produced the block; fees in blocks produced by the bootstrap authorities are burned.

### 5.5 Finality

Finality is Murimaru's own, in the style of **Casper FFG** (`pallet-mr-finality`):

- Every **50 blocks** there is a checkpoint.
- Committee members vote `source → target`, from the last justified checkpoint to the new one, signing with their
  ML-DSA-44 block key. Votes enter the chain as transactions without an account.
- When more than **two thirds** of the committee vote for a target, it becomes justified; if it is the next
  checkpoint after the source, the source becomes **final**.
- **One member, one vote.** Weight has no cap per bond, so weighted votes would let one huge bond pass a third and
  stall finality.

A block is final about 5 to 10 minutes after it is produced; until then the longest chain rules. With a full
committee, votes add about 80 MB per day (they stop entering once two thirds is reached). Without post-quantum
aggregate signatures there is no way to shrink them; the checkpoint interval is the knob.

### 5.6 Punishments

- **Double signing:** two blocks in the same slot (`report_double_block`), or two contradictory votes, at the same
  height or one surrounding the other (`report_equivocation`). Any node that sees the evidence reports it, and the
  ML-DSA signatures are the proof. Penalty: **20 % of the bond** and 30 epochs out (jail). Each offence is pinned to
  one epoch, so it is never punished twice. The practical consequence: the same block keys must never run on two
  nodes at once.
- **Not producing:** a member that was due 15 blocks and produced none is set aside until the next election, with
  no fine. Time when the whole chain was stopped does not count.
- **Not measuring:** a member that does not open its measurements forfeits its block rewards for that epoch.
- **Committing to the seed and not revealing:** forfeits that epoch's block rewards and is left out of the next
  committee; the bond is not touched, because the usual cause is a restart or a lost connection (B90).
- Other penalties in the parameters (provable false receipts 50 %, prolonged unavailability 1 %) wait for their
  proofs to be implemented.

### 5.7 The epoch seed

Relays' positions on the descriptor ring depend on a public random **epoch seed**. Without a VRF, it comes from a
**commit and reveal** by the committee (`pallet-mr-beacon`, B89):

- In the first half of each epoch, each member commits to the hash of a secret, signed with its block key; in the
  second half, it reveals the secret.
- The secret is the hash of a deterministic ML-DSA signature over the epoch number, so the node recomputes it and
  never stores it.
- At the start of epoch `E`, the seed of `E + 1` is the hash of `E`'s seed and the secrets revealed during `E − 1`.
  It is known a day before use, as in Tor, so services can publish in time.

**Known limit:** whoever withholds a reveal can choose between two possible seeds (with `k` colluding members,
among `2^k`), as in RANDAO. Withholding costs a day of rewards and a committee seat each time and is visible on the
chain, but the bias is not removed; that needs a VRF or a secret shared by the committee.

### 5.8 Bootstrap and continuity

At genesis there is no committee. A fixed set of **bootstrap authorities** produces, votes and measures until the
committee gathers `min_committee` relays with block keys (20 on the main network, provisional; 5 on the public
testnet). After that they never come back. If relays go missing later, the previous set stays in place: an old
committee is better than a stopped chain.

### 5.9 The chain's own peer-to-peer network

The blockchain nodes talk to each other over `litep2p` with a patch that adds a post-quantum step at the end of its
Noise XX handshake (B101):

- **Secrecy.** Inside Noise's encrypted channel, the caller sends a fresh ML-KEM-768 key and the other side
  encapsulates; both directions switch to keys derived from that secret and from
  `T = SHA-256(domain ‖ handshake hash ‖ ek ‖ ct)`. Reading the traffic needs breaking X25519 and ML-KEM-768.
- **Identity.** Each side signs `T` with an ML-DSA-44 key derived from its Ed25519 node key. The two keys form the
  **hybrid node identifier**.
- **Which identifier is accepted:** bootnodes are listed in the chain specification with their identifier
  (`pqBootnodes`), which must match. Other nodes are pinned on first contact, like SSH's `known_hosts`; one that comes
  back with another key is cut off. The gap is the first contact with a node that is not a bootnode, and the worst an
  impostor can do there is isolate a node: blocks and finality are already signed with ML-DSA.
- The protocol is named `/murimaru/noise-mlkem/1`, so an unpatched node does not negotiate. The classical libp2p
  backend and WebRTC (classical DTLS) are not available.

The repository carries only the patch; a script fetches the exact `litep2p` release from crates.io, checks its
SHA-256 and applies it before building.

## 6. Proof of Bandwidth

### 6.1 The problem

Proving "I carried X bytes of useful traffic" is much harder than proving "I computed a hash". The obvious attacks
are:

- **Self-traffic:** sending fake traffic between one's own nodes to collect rewards.
- **Sybil:** splitting one operator into many identities.
- **Fabricated receipts:** colluding relays signing receipts for traffic that never existed.
- **Privacy:** payment records can reveal who talks to whom.

Murimaru answers with three pieces: payment for real traffic, independent measurement by the committee, and an
emission that can never pay more than the traffic burned.

### 6.2 Paying for traffic: channels and vouchers

The strongest evidence that traffic was real is that **someone paid for it**.

- A **credit** pays for 1 MiB forwarded by one relay and costs **10,000 val** (0.0001 MRMR, provisional).
- A client opens a **payment channel** in favour of one relay, depositing credits, and pays as it goes with
  **vouchers** carrying the accumulated total. The relay cashes in with the latest voucher. A 3-hop circuit uses three
  channels.
- Vouchers are signed with an **ML-DSA-44 key of the channel's own**, derived from the wallet seed, and fix the chain
  and the channel number, which is never reused. A voucher is 2,436 bytes and travels in two `Pay` cells encrypted for
  that hop; per mebibyte that adds 0.24 % of traffic (B88).
- When a relay cashes in, **10 % of the fee is burned** and 90 % goes to the relay. Cashing in costs a transaction fee
  (about 0.001 MRMR), so by default a relay waits until it has 256 credits.
- Closing a channel takes 2 epochs, so the relay has time to cash in; what is left goes back to the payer.

### 6.3 Paying per circuit

- Each relay gives a new circuit **32 free cells**, enough to build it and send the first payment. After that it
  carries only what has been paid and closes the circuit when the payment runs out.
- Payment is made in advance, one credit (780 cells) at a time, and renewed when fewer than 512 cells remain. Cells in
  both directions count. What a circuit paid and did not use is lost.
- In a visit to a hidden service, each side pays for its own half: the visitor for its circuit, the site for its own.

### 6.4 Payments from Himemaru by default: purses

Direct channels show on the chain which account pays which relay and when, and together with timing that would weaken
a visitor's anonymity. So **relays are paid from the private layer by default** (B91); paying from a public account
needs an explicit option.

- A new kind of private spend, the **funding spend**, creates a **purse** on the chain instead of paying an account:
  its first note is bound to a fingerprint of the purse key, a refund key and the number of credits. The purse is
  controlled by an ML-DSA-44 key of its own.
- With the purse, the client opens channels (up to 8 per request), tops them up and closes them, with numbered
  requests signed by the purse key. **No account signs anything.** Funding spends and requests travel unsigned; the
  funding fee (0.031 MRMR) comes out of the spend itself and goes to the block producer, and each request burns 2
  credits plus 2 per channel it opens, which curbs abuse without an account to charge.
- The wallet funds 16,384 credits (1.6384 MRMR) at a time, enough for many channels and top-ups.
- When a channel closes, what is left returns to its purse; when the purse closes, its balance returns to Himemaru as a
  new note, with a key set aside when the purse was opened, even if the owner is offline.
- **What shows:** that a purse pays certain relays and how much, and that its channels belong to the same person. Not
  whose purse it is. The wallet uses a new key for every purse.
- Sites and auditors pay from purses too: a site paying from its account would link its owner to its hidden service,
  and an auditor paying from its account would let the measured relay recognise its probes.

### 6.5 Measurement by the committee

Payments say how much traffic was bought, not how much a relay can carry. Capacity is measured independently, by the
**committee itself** (B68–B73):

- **Every committee member audits every other relay.** No smaller group is drawn: a small group is easier to capture
  than the whole committee (with a third of the committee in hostile hands, a draw of 15 ends up with an honest
  minority almost one time in ten).
- **How:** three simultaneous circuits with the measured relay **in the middle** and random neighbours; the last hop
  echoes what it receives. Each probe uses a different link identity and pays like any client, from a purse. Speed is
  measured once per epoch and availability about 24 times.
- **Sealed votes and median.** Auditors commit to their readings until 80 % of the epoch and then open them. The score
  of each relay uses the median. Not naming a relay counts as zero, and nobody rates itself. If no more than half the
  auditors finish, scores stay as they were.
- **Measuring is paid with blocks:** an auditor that does not open its readings loses that epoch's block rewards. There
  is no separate budget.
- **Diversity:** a relay's diversity factor is 1 divided by the number of reachable relays in the same network (/24 in
  IPv4, /32 in IPv6). Latency coordinates remain future work.
- Before the first committee, the genesis auditor accounts measure; after it, they never do again.
- Relays can cap their own speed, and at most 2,048 relays are measured per epoch.

### 6.6 Score and weight

```
B = min(EWMA(verified bandwidth), per-node cap) × availability × diversity
W = S^0.4 × B^0.6         computed exactly as  W = ⌊(S² · B³)^(1/5)⌋
```

- **EWMA** with 20 % weight for the newest epoch, to reward stability.
- **Per-node cap:** 1 % of the network's total bandwidth.
- **S** is the bond, **B** the score. Both exponents are sublinear, which slows concentration. Splitting into many
  identities is weight-neutral (0.4 + 0.6 = 1), so the minimum bond and diversity are what stand against it (B30).
- **Two averages** are kept: the one measured by probes, which elects the committee and splits the bootstrap emission,
  and the one paid by clients (bounded by what the probes say the relay can carry), which splits the demand emission.
  Keeping them apart means neither seats nor bootstrap emission can be bought with self-traffic.
- Everything is integer arithmetic (a 320-bit product for the weight), so every node computes the same result; vectors
  come from an independent Python reference.

### 6.7 How the emission of an epoch is split

The emission scheduled for an epoch (section 10.3) is split in three parts (`mr-chain/src/rewards.rs`):

1. **Producers: 20 %**, in proportion to the blocks each produced.
2. **Bootstrap:** a fraction `g` of the rest, falling linearly from 100 % to 0 over the first **214 epochs** (about
   seven months). It is split by the weight measured by probes and needs no paid traffic, so relays are paid while
   demand is still low.
3. **Demand:** the fraction `1 − g`, split by the weight of paid traffic. **Each relay earns at most 90 % of what its
   own traffic burned** in that epoch.

The cap in part 3 is per relay, not only global. With a global cap and sublinear weights, an attacker with a little
self-traffic would get paid out of what everybody else burned. Per relay, any group of colluding identities always
earns less than it burned, whatever the price, burn rate or weights (B26).

Whatever is not paid out is added to the **demand** part of the next epoch, where it can only be earned with paid
traffic under the same cap; it keeps waiting for real demand. Total emission never exceeds the schedule (B92).

A consequence worth stating plainly: after the bootstrap, a relay's net fees plus emission never exceed what clients
paid (apart from the producers' share). Only the bootstrap emission is a real subsidy, and much of the scheduled
emission may never be minted if demand stays low (B28, B29).

### 6.8 Against Sybils and self-traffic

No single measure is enough; the design is defence in depth:

- **Minimum bond:** 150 MRMR per relay (about 0.0007 % of the supply; 15 tMRMR1 on the public testnet). Withdrawing
  takes 21 epochs, during which the bond can still be slashed.
- **Emission capped by burn:** self-traffic always loses money after the bootstrap (section 6.7).
- **Fixed 10 % burn** on bandwidth fees. An adaptive 10–50 % burn was simulated and did not improve relay income; it
  only minted and burned more (B28).
- **Committee by measured capacity**, measured by the whole committee with a median.
- **Diversity factor** for relays sharing a network.
- A **per-client cap**, proposed in v0.4, was dropped: it cannot coexist with private payments, since nobody can tell
  which client a credit came from (B31).

## 7. Himemaru, the private layer

Terumaru, the public ledger, shows every balance and transfer. **Himemaru** is a private layer next to it, in the
spirit of Litecoin's MWEB: optional, entered and left at will, hiding both **balances and transactions**. It is built
on **MatRiCT+**, a lattice-based scheme for confidential, ring-hidden payments, so its privacy does not rely on
elliptic curves or pairings that a quantum computer would break (B84).

### 7.1 How it works

- **The reserve** holds notes. Each note is published as a key (3,584 bytes) and a coin (4,480 bytes) that commits to
  its amount; whoever has the opening (461 bytes) can check the amount.
- **Deposit (shield):** moves public balance into up to 16 new notes. Amounts are visible at that moment.
- **Payment:** spends **two notes** and creates **two** (one for the payee, one as change). The two spent notes form
  one row hidden among **50 rows** (100 notes) of the reserve chosen by the wallet, and the proof does not say which row
  is real. The amounts of the new notes are encrypted for their owners with ML-KEM-768 and ChaCha20-Poly1305. A payment
  is about 97 KB.
- **Withdrawal (unshield):** like a payment, but the first new note is opened and paid to a Terumaru account.
- **Serial numbers** stop double spending. Each is the SHA3 hash of a single-use **ML-DSA-65** key that signs the
  whole record together with the genesis and its position, so nobody can reuse a proof or redirect a withdrawal.
- **Invoices instead of fixed addresses.** A payee gives an `H…` (`tH…` on test networks) invoice with a note key and
  an ML-KEM key; it is about 7,600 characters and good for one payment. Lattice keys do not derive like curve keys,
  so a short, fixed address will need an invoice service over the private network.
- **Recovery:** all Himemaru keys come from the account seed. With the account file the wallet finds its notes again by
  walking the reserve.
- **Turnstile:** the reserve counts how much the notes back. A withdrawal larger than that is refused, so even if the
  cryptography failed and someone minted hidden amounts out of nothing, they could not take out more than went in.
- **Fees:** a private payment or withdrawal costs about **0.031 MRMR**; a deposit of 16 notes about 0.025 (provisional
  until benchmarks, B86).

### 7.2 Implementation

The engine is the C implementation of `xian-matrict` (Xian Technology), copied with its licences (MIT and 0BSD) and
wrapped in a safe Rust interface that reproduces Xian's conformance test byte for byte. The profile is fixed: two notes
in, two notes out, rows of 50. The engine does not build for WebAssembly, so **the node verifies the proofs** through
host functions (`verify_spend`, `check_coin`, `valid_key`); verification is integer-only and deterministic, suitable
for consensus. A payment proof takes about 10 ms to verify.

### 7.3 Status and known limits

**Himemaru is for test networks only until an independent review** of MatRiCT+ and of this use of it. Xian does not
use it on its main network either: the optimised sampling has no anonymity proof. The chain's root key can pause the
reserve. Permission to use MatRiCT+ will be asked of Monash University; if it is refused, the engine changes.

Known limits (B85):

- The account that signs a payment to an invoice, and pays its fee, is visible. For payments to relays this is solved by
  purses (section 6.4); for invoices the proof needs to admit a public fee.
- A spend always uses two notes, so someone who has received a single payment cannot spend it until they receive
  another or deposit; each payment leaves the payer one note fewer.
- Deposits are public and say which account their notes come from. If a wallet spends two notes from the same deposit
  together, the pair stands out among the decoys. Decoy selection must imitate real pairs, and is to be designed with
  the review.
- Optional **viewing keys**, to show one's own payments without being able to spend, are decided and not yet built.

## 8. Readable names: .muri and .maru

### 8.1 Model

- Names are registered **on the chain** by paying MRMR. Services happy with a cryptographic address (section 4.7) pay
  nothing.
- `.muri` and `.maru` are **technically identical**, like `.com` and `.org`, but they share **one namespace**: a label
  exists under only one of them. Registering `example.muri` reserves `example.maru` for the same holder, who can claim
  it at **half price** or leave it unclaimed; unclaimed, it resolves to nothing but nobody else can register it. A twin
  claimed later pays for the remaining time, and the twin always moves with the main name when transferred (B33).
- **The owner** is a Terumaru account. It registers, renews, claims the twin, transfers and points the name.
- A name **points to a cryptographic address** of a service, distinct from the owner account. The chain stores the
  address's 35 bytes, version included, so it knows which signature scheme to rebuild it with (B35). If a server is
  compromised, the owner points the name to a new address without losing it.

### 8.2 Registration rules

| Length | Yearly price |
|---|---|
| 1 character | 500 MRMR |
| 2 | 200 MRMR |
| 3 | 100 MRMR |
| 4 | 50 MRMR |
| 5 | 20 MRMR |
| 6 or more | 5 MRMR |

- Labels are 1 to 32 characters: ASCII letters, digits and hyphens, case-insensitive, not starting or ending with a
  hyphen, and no punycode (`xn--`). Lookalike characters from other scripts are therefore impossible. A short list of
  technical names is reserved.
- **Every registration needs a prior commitment** (a hash of the name, owner and a salt), revealed between 10 blocks
  and one day later, so nobody can front-run a registration they saw coming.
- **Names of up to 3 characters are only sold at auction:** 7 days, raises of at least 5 %, and a late bid extends the
  close by 100 blocks.
- Names are paid by the year, up to 10 years ahead. An expired name has 30 days of grace before it is free again.
- **Half of every payment is burned**; the other half goes to the treasury.
- An expired name is simply free when queried, and anyone can settle a finished auction, so the chain needs no
  per-epoch sweep.

### 8.3 Resolution

Today the client resolves a name by reading the chain's state from a node, which it can reach through the Murimaru
network itself (section 9.3), so the node does not learn who asks. Light-client verification with Merkle proofs
against finalized state, and private information retrieval to hide which name is being asked for, are future work.

## 9. Using the network

### 9.1 The command

Everything is driven by one program, `murimaru`: accounts and transfers, Himemaru, running a relay, publishing a
site, registering names, browsing, measuring, and a test faucet. It speaks English by default and Spanish with
`--lang es`. Long-running modes follow the chain and reconnect if the node restarts.

### 9.2 The browser: a local proxy and a panel

`murimaru proxy` opens an HTTP proxy on `127.0.0.1:4321`, in the spirit of I2P's, and a read-only panel on
`127.0.0.1:3210` (B76–B78).

- The proxy only leads to `.muri`, `.maru`, `.muri32` and `.maru32`. Anything else is refused on the machine with a
  page explaining that the network has no exit nodes. It does not tunnel HTTPS: circuits are already encrypted end to
  end, and nobody would sign a certificate for a site with no exit.
- Pages are served with a content policy that forbids loading anything from outside the site itself, which would give
  away the viewer.
- Each site gets its own circuit and its own link identity, closed after 10 minutes without requests.
- The panel shows the network's state, the relays with what the committee measured, the visited sites and the payment
  channels. It answers only requests addressed to its own host and refuses any request coming from another page, so a
  site cannot read what is being visited.

### 9.3 Reaching the chain through the network

A program has to reach the chain to pay relays, and has to pay relays to use the network. Murimaru breaks the loop in
two steps, so the client never needs a classical `wss://` connection to a node (B99):

1. **Bootstrap gate.** A relay from a fixed list lets traffic through to its own node over a one-hop circuit, free
   but capped: 10,000 cells (about 13 MB) per circuit and 64 circuits at a time. Through it the client reads the relays
   and epoch seeds and funds an **access purse** from Himemaru.
2. **Node site.** A node can publish access to itself as a hidden service. The access purse pays for circuits to it,
   and everything else, including funding the browsing purse, goes that way.

The gate relay sees the client's IP address and the access purse; the node sees neither. The two purses use different
keys and cannot be linked on the chain. A client needs private balance for the first step; verified bootstrap lists,
backed by light-client proofs, are future work.

## 10. Tokenomics

### 10.1 Parameters

- **Symbol:** $MRMR. Test coins: tMRMR1 on TesutonettoWAN, tMRMR2 on TesutonettoTSUU.
- **Maximum supply:** 21,400,000 MRMR, never more.
- **Decimals:** 8. The smallest unit is the **valenaru** (val): 1 MRMR = 100,000,000 val, so the whole supply is
  2.14 × 10¹⁵ val.

### 10.2 Distribution

| Allocation | Share | MRMR | Unlocking |
|---|---|---|---|
| Relay and validation rewards | 80 % | 17,120,000 | emitted by eras over decades |
| Treasury and development | 10 % | 2,140,000 | 1-year cliff, then linear until year 4 |
| Launch incentives | 10 % | 2,140,000 | 10 % at genesis, the rest linear over 4 years |

The launch allocation releases 10 % at genesis because otherwise nobody would hold MRMR for a relay bond and the
network could not start (B32). **At genesis only 214,000 MRMR exist**: what the launch allocation unlocks. There is no
separate allocation for the founding team; if contributors are paid in MRMR, it comes from the treasury or launch
allocations, and that will be published.

### 10.3 Emission schedule

Rewards are emitted by **eras of 1,461 epochs** (four years of one-day epochs). Era `k` emits

```
⌊R / 2^k⌋ − ⌊R / 2^(k+1)⌋       with R = 17,120,000 MRMR
```

so the series adds up to **exactly** `R`. The first era emits 8,560,000 MRMR, about **5,859 MRMR per epoch** or
**0.41 MRMR per block**; each era emits half the previous one. Within an era emission is uniform, computed as a
difference of running totals so no rounding is lost.

That is the **schedule**, an upper bound. What is actually minted depends on demand (section 6.7): unclaimed emission
carries over to the next epoch's demand part, and only paid traffic can earn it.

### 10.4 Flows of value

- **Demand:** bandwidth payments, name registrations and renewals, transaction fees.
- **Sinks:** 10 % of bandwidth fees, 50 % of name payments, fees in blocks made by bootstrap authorities, purse request
  costs, and the bonds locked by relays.
- **Supply:** relay and producer rewards.

With a fixed supply and continuous burn the system can be **deflationary in the long run**. That is good for scarcity,
but bandwidth must stay affordable and relays must still have a reason to run when emission is low. In the long run,
sustainability depends on **fees paid by users** replacing emission, not on the coin's price rising.

### 10.5 Transaction fees

Fees pay for computation and bytes, and post-quantum signatures are large. Measured on the chain (provisional until
benchmarks): a public transfer costs about **0.0017 MRMR**, a private payment or withdrawal about **0.031 MRMR**, a
deposit of 16 notes about 0.025 MRMR. Fees go to the block producer.

## 11. Cryptography

| Use | Scheme | Kind |
|---|---|---|
| Link between neighbours | TLS 1.3, X25519MLKEM768; ML-DSA-44 signature over the session | hybrid |
| Chain peer-to-peer network | Noise XX + ML-KEM-768; Ed25519 + ML-DSA-44 identity | hybrid |
| Circuit handshake and introductions | X25519 + ML-KEM-768 | hybrid |
| Relay identity and registration | Ed25519 + ML-DSA-44, both required | hybrid |
| Accounts | Ed25519 + ML-DSA-44, both required | hybrid |
| Block seals, finality votes, epoch seed | ML-DSA-44 | post-quantum |
| Payment channel vouchers, purse requests | ML-DSA-44 (single-use keys) | post-quantum |
| Service identity and addresses | ML-DSA-44 | post-quantum |
| Himemaru proofs | MatRiCT+ (lattices); ML-DSA-65 single-use keys; ML-KEM-768 for amounts | post-quantum |
| Cell content | LIONESS wide block with BLAKE3; per-hop MAC chain | symmetric |
| Addresses, identifiers, checksums | SHA3-256 with domain prefixes | hash |
| Ring positions, descriptor keys, internal MACs | BLAKE3 | hash |

**Why hybrid in some places and pure post-quantum in others.** Where a key lives long and is the root of an identity
(accounts, relays, links), Murimaru keeps a classical key next to the post-quantum one: the post-quantum schemes are
young, and the hybrid holds as long as either part does. Where keys are single-use or where size and speed matter
most (votes, seals, vouchers, Himemaru), they are post-quantum only. Nothing is classical alone (B98).

**Why SHA3-256 for addresses.** Identifiers that cannot change without breaking everything use the NIST standard
with the longest analysis record, from the same family as the SHAKE functions inside ML-KEM and ML-DSA. The version
byte of each address allows moving to another hash. BLAKE3 is used where speed matters and nothing is permanent; the
chain's state trie keeps Substrate's own hash.

**Signing with ML-DSA.** The `ml-dsa` library signs with an empty context, so domain separation is done with explicit
prefixes in every signed message.

**Implementation libraries:** `ml-kem`, `ml-dsa`, `x25519-dalek`, `ed25519-dalek`, `blake3` and `sha3` from the Rust
ecosystem, and `xian-matrict` for MatRiCT+. None of the post-quantum libraries has had an independent audit yet; this
is a precondition for the main network (section 16).

## 12. Threat model

| Threat | Description | Mitigation |
|---|---|---|
| Sybil | Many identities of one operator | Bond, per-node cap, diversity factor; splitting is weight-neutral |
| Self-traffic | Paying oneself to collect emission | Per-relay cap at 90 % of own burn, fixed 10 % burn, committee chosen by probes |
| Buying a committee seat | Self-traffic to look bigger | Election by measured capacity, not by paid traffic |
| Fabricated measurements | Colluding auditors | Every member measures, sealed votes, median, no self-rating |
| Double signing | Two blocks or contradictory votes | ML-DSA evidence reported by any node; 20 % slash and jail |
| Long-range attack | Rewriting old history | Checkpoint finality; weak-subjectivity checkpoints planned |
| Seed bias | Withholding a reveal | Costs a day of rewards and a seat, visible; not eliminated |
| Tagging | Marking cells to link the ends | Wide-block encryption, per-hop MAC chain, permuted slots |
| Traffic correlation | Watching both ends of a circuit | Fixed cells (mitigates, does not solve); no cover traffic yet |
| Global passive adversary | Watching the whole network | Out of scope |
| Payment linking | Linking a visitor to relays through payments | Purses funded from Himemaru; new key per purse |
| Harvest now, decrypt later | Recording traffic for a future quantum computer | Hybrid key exchange on every link and circuit |
| Quantum forgery | Forging signatures with a quantum computer | ML-DSA everywhere; hybrids need both broken |
| Impersonating a relay | Pretending to be a registered relay | Link signature with the registered ML-DSA key |
| Eclipse | Isolating a node | Bootnodes pinned with their hybrid identifier; peers pinned on first contact |
| Next-producer DoS | Aura's order is known in advance | Accepted cost; a post-quantum VRF would fix it |
| DoS on relays | Flooding a relay | Free cells capped at 32, payment required, bounded queues |
| Descriptor flooding | Pushing a real descriptor out | Per-position cap; **open** until publication credits |
| Fake introductions | Making a site spend on bogus visits | Visitor cap of 64; **open** (needs proof of work or payment) |
| Lookalike addresses | Grinding keys for a similar address | Show the full address, use registered names |
| Name squatting | Hoarding names | Price by length, yearly renewal, auctions for short names |
| Hidden inflation in Himemaru | A flaw in the proofs | Turnstile: withdrawals never exceed what entered |

**Acknowledged limit.** Like every low-latency network, Murimaru does not guarantee anonymity against someone who can
watch both the entry and the exit of a user's traffic at the same time. It must not be described as "absolute
anonymity".

## 13. Legal and usage considerations

- Having no exit nodes protects relay operators from the most common problem (traffic leaving towards the internet),
  but it **is not legal immunity**: operators' liability varies by jurisdiction, and the network can be misused, like
  any privacy technology.
- **Operators of hidden services** are responsible for what they host; the protocol does not and should not claim
  otherwise.
- Relays storing descriptors keep encrypted data they cannot read; the usage policy should say so.
- Specialised legal advice is recommended before launch on the nature of the token and securities regulation in each
  jurisdiction, the acceptable-use policy and the token distribution.
- App stores and infrastructure providers may impose restrictions; clients should be open source and reproducible.

## 14. Known limits and open problems

These are the gaps that remain, in the order they matter for a main network.

1. **No audit.** MatRiCT+ and its sampling, the `ml-kem` and `ml-dsa` libraries, the patched `litep2p`, the cell
   format and the economics have not been independently reviewed. Himemaru stays on test networks until then.
2. **No padding or cover traffic.** Timing and volume are visible; random cell padding and cover traffic are planned.
3. **Descriptor publication costs nothing**, so a known address can be flooded (section 4.8). Publication credits are
   needed.
4. **Fake introductions** can make a site spend about 3 credits each; a proof of work or a payment in the
   introduction is needed.
5. **Epoch seed bias** by withholding reveals (section 5.7); a post-quantum VRF or a committee-shared secret would
   remove it.
6. **Predictable producers** under Aura (section 5.4).
7. **Measurement limits:** relays behind one shared connection are measured one at a time and each seems to have all
   of it; a lazy auditor can repeat last epoch's public readings; a majority of the committee decides the next
   committee; in small networks auditors crowd the same relay and see it slower than it is (B74).
8. **Guards and weighted path selection** are not implemented: clients pick relays at random among those that answer.
9. **Light client:** clients trust the node they read from (reached privately through the network). Merkle proofs
   against finalized state, verified bootstrap lists and private name resolution are future work.
10. **Himemaru:** visible signer for invoice payments, two-note spends, linkable deposits, decoy selection (section
    7.3); viewing keys and short addresses are pending.
11. **Space:** post-quantum seals and votes cost about 36 MB and up to 80 MB per day.
12. **Weights and fees** are provisional until benchmarks.
13. **Store parameters** (replicas, validity, publication cost) and the initial values of `params.rs` are starting
    points to calibrate on the testnet.

## 15. Governance

- **Today:** development and test networks have an administrator key (Sudo) that can pause the Himemaru reserve and
  upgrade the runtime. On TesutonettoWAN the administrator also holds the launch allocation that feeds the faucet.
- **Initial phase:** upgrades coordinated by the project and the treasury, with a public decentralisation schedule.
- **Mature phase:** on-chain governance with capped, stake-weighted voting on parameters (fees, caps, committee size),
  treasury spending and runtime upgrades, with delays that give time to react.
- **Critical parameters** (supply cap, emission schedule, address formats) are protected by supermajority rules or
  immutable.

## 16. Test networks and roadmap

### 16.1 TesutonettoWAN

The first public test network is **TesutonettoWAN**, with the coin **tMRMR1** (B102). It is the same runtime as the
main network, with the network kind "test" in its genesis:

- **8-day rounds.** Each round is a new chain whose genesis carries the round number and its end time, computed from the
  clock. When a round ends no further block is valid; nodes and long-running clients restart on the next round by
  themselves, and everyone computes the same genesis without coordinating. Test coins are worthless, and the restarts
  keep the network from turning into free hosting.
- **One-day epochs, committee from 5 relays, bond of 15 tMRMR1.**
- **One authority at first:** the project's server produces, votes and measures until five relays with block keys
  form a committee.
- **Faucet:** 20 tMRMR1 per address per day, at most 3 requests per connection per day.
- The program starts on the main network by default; the test network is chosen on purpose and the panel marks it.

The next, **TesutonettoTSUU** (tMRMR2), will be stable, without restarts.

### 16.2 Roadmap

1. **Research and simulation** — *done.* Protocol, formats, economic simulator, Python references.
2. **Prototype network** — *done.* Onion network over `libp2p`, hybrid handshake, addresses, descriptor store.
3. **Chain** — *done.* Pallets for names, relays, bandwidth, committee, finality, beacon and Himemaru;
   post-quantum consensus; the network and the chain joined in one program.
4. **Public testnet** — *now.* TesutonettoWAN, then TesutonettoTSUU. Benchmarks, calibration of parameters, padding
   and cover traffic, publication credits, guards.
5. **Audits and main network** — independent review of the cryptography, the network and the economics; MatRiCT+
   licence; SS58 registration; launch with initial governance and a decentralisation schedule.
6. **Evolution** — post-quantum VRF, light clients and private name resolution, Himemaru viewing keys and short
   addresses, on-chain governance.

## Annex A. Parameters

| Parameter | Value |
|---|---|
| Maximum supply | 21,400,000 MRMR, 8 decimals (1 MRMR = 10⁸ val) |
| Split | 80 % rewards, 10 % treasury, 10 % launch |
| Emission | eras of 1,461 epochs; 8,560,000 MRMR in the first; each era half the previous |
| Bootstrap | 214 epochs, probe-measured share falling from 100 % to 0 |
| Block time | 6 s |
| Epoch | 14,400 blocks (one day); 50 on development networks |
| Session | 600 blocks (one hour) |
| Checkpoint | every 50 blocks; final with more than two thirds of the committee |
| Committee | up to 100 relays; at least 20 to replace the bootstrap authorities (5 on TesutonettoWAN) |
| Producers' share | 20 % of each epoch's emission |
| Demand cap | each relay earns at most 90 % of its own burn |
| Bandwidth burn | 10 % of each fee |
| Credit | 1 MiB through one relay = 10,000 val |
| Minimum bond | 150 MRMR (15 tMRMR1 on TesutonettoWAN) |
| Unbonding | 21 epochs |
| Penalties | double signing 20 % + 30 epochs out; false receipts 50 %; prolonged absence 1 % |
| Score | EWMA 20 %; per-node cap 1 % of network bandwidth; `W = S^0.4 × B^0.6` |
| Cell | 1,344 bytes, 1,262 of payload, 4 tag slots of 16 bytes |
| Circuit | at most 3 hops plus the end-to-end layer; 6 hops between client and service |
| Free cells per circuit | 32; then paid one credit (780 cells) at a time |
| Bootstrap gate | 10,000 free cells per circuit, 64 circuits |
| Descriptor | 5,486 bytes signed, 5,518 encrypted; up to 8 introduction points; valid at most 4 epochs |
| Descriptor store | 4 per position, 4,096 positions per relay; 3 replicas in the reference client |
| Service address | 35 bytes, 56 base32 characters, version `0x13` (ML-DSA-44), ends in "t" |
| Account address | `T…` main (57 characters), `tT…` test (58); SS58 prefix 214 |
| Names | labels of 1–32 characters; 5 to 500 MRMR per year; twin at 50 %; 50 % burned; auctions up to 3 characters |
| Himemaru | 2 notes in, 2 out, hidden among 50 rows; payment ≈ 97 KB; fee ≈ 0.031 MRMR |

*This document is a technical description for design purposes. It is not an offer of securities, nor legal or
financial advice. The test coins have no value.*
