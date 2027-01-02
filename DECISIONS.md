# Decisions and findings

A living record of why each design decision was made, and of what the code and the simulations showed.
**Whitepaper 1.0** (`docs/murimaru-whitepaper-v1.0.md`) covers everything recorded up to B105 (B106 onwards goes into the next version); anything added
later goes into the next version of the whitepaper. Sections A and B keep the history: some older entries were
replaced by newer ones, and they say so.

Spanish version: `DECISIONS_es.md`, with the same numbering (the code cites entries as "DECISIONS B101").

## A. Already in whitepaper v0.5 (kept so the reason is not forgotten)

| Topic | Decision | Reason |
|---|---|---|
| Cells | 1,280 B (1,252 of payload) | the hybrid handshake takes 1,120 B |
| Circuits | Tor-style telescoping, not "Sphinx-style" | low latency, bidirectional, streams |
| Handshake | hybrid X25519 + ML-KEM-768 (kept) | ML-KEM is unaudited; X25519 gives the only forward secrecy |
| Introduction | secret token per introduction point, inside the encrypted descriptor | the relay does not know the address and nobody can take someone else's spot |
| Descriptor | 5,518 B encrypted, fixed length, 8 slots, revision, validity ≤ 4 epochs, salt | hides the number of points; the service's session keys had not been counted |
| Ring | relay positions use the chain's epoch seed | prevents manufacturing relays next to a target service |
| Signature | domain prefix in the message | `ml-dsa` 0.1.3 only signs with an empty context |

(Later changes: cells are 1,344 B since B96, and the handshake is 1,124 B since B19.)

## B. Findings after v0.5

1. **Descriptor transport.** A blob (5,518 B) does not fit in a cell: publishing takes 5 cells; fetching the
   4 possible replicas of a position takes about 20 cells. Commands `DirPut`, `DirGet`, `DirChunk`, `DirAck`
   with fragmentation; the relay checks the exact length.
2. **Store caps (provisional).** 4 descriptors per position, 4,096 positions per relay, the oldest dropped,
   idempotent publication. (Since B104 the oldest position is dropped when the store is full.)
3. **Spam limitation, demonstrated.** With no publication cost, whoever knows an address can fill its position
   and push out the real descriptor (dropping by age). Test
   `known_limitation_flooding_a_position_evicts_the_real_descriptor`; it has to be inverted once publication
   credits exist (open decision 11).
4. **Circuits per link.** A relay identifies circuits by (previous link, `circ_id`); the `circ_id`s towards the
   next hop are assigned by the relay itself. A collision bug was fixed.
5. **Introduction keys.** `INTRODUCE1` encrypts the rendezvous point and the cookie with single-use keys derived
   from DH(x, B) and the ML-KEM secret, without waiting for an answer. It takes 1,232 of 1,252 B.
6. **End-to-end layer = fourth hop.** Its keys are added to the circuit as one more hop; the rendezvous point
   splices and only knows its own layer. The service uses the roles reversed.
7. **Each cell's tag is checked only by the recipient** (a Tor-like limit: *tagging*); integrity between
   neighbours is left to the encrypted transport (`libp2p`). (Replaced by B96.)
8. **Pinned versions the tests pass with:** ml-kem 0.3.8, ml-dsa 0.1.3, x25519-dalek 2.0.1 (3.0 exists),
   blake3 1.8.x, sha3 0.10 in `mr-addr` (0.12 coexists because of ml-kem).
9. **Name rule.** With a maximum label of 32 characters, "reject labels shaped like a 56-character address" is
   redundant (already applied in v0.5).
10. **The way back is checked per link.** `handle_from_next(from, cell)` indexes by (next hop, `out_id`): a
    neighbour that is not the circuit's next hop cannot inject cells even if it guesses the identifier.
11. **Direction in the frame, not in the cell.** On a real link a cell with the same `circ_id` may come from the
    previous hop or from the next (both sides choose identifiers); the frame carries 1 direction byte
    (`Forward`/`Backward`) before the cell. Discarded alternative: splitting the identifier space by link role
    (as Tor does).
12. **Network/cell responsibilities.** The transport authenticates and encrypts the link and carries frames;
    everything else (layers, recipient MAC, recognition, introduction, rendezvous) belongs to the cell core and
    does not depend on the transport.
13. **One unidirectional stream per neighbour and direction** (protocol `/murimaru/cell/1`, now `/2`: B96);
    answering whoever called us reuses their connection and does not need their address.
14. **Pinned libp2p versions:** `libp2p =0.56.0` and `libp2p-stream =0.4.0-alpha` (both on `libp2p-swarm 0.47`).
    Newer versions exist (`libp2p-stream 0.5.0-alpha` uses swarm 0.48) and would have to be upgraded together.
15. **Static directory standing in for the chain** (`mr-node::Directory`): relays with (identifier, `PeerId`,
    address, onion keys) and an epoch seed derived from a "genesis". A neighbour's link identifier is its
    `relay_id` if it is in the directory and a hash of its `PeerId` if not (a client). The core only uses it as
    an opaque key.
16. **Network client with queued events** (`mr-node::NetClient`): one transport for several circuits; events not
    expected at that moment are kept (a service receives `INTRODUCE2` while building other circuits).
17. **On-disk directory format (v1, text):** an optional `genesis <hex>` and one line
    `relay <relay_id> <PeerId> <multiaddr> <x25519> <ML-KEM ek>` per relay (≈ 2.5 KB per line because of the
    ML-KEM key). Each relay writes its line (`--entry-out`) and relays reread the file every 500 ms.
    Provisional: the chain replaces it (B51).
18. **Demo binaries** (`mr-relay`, `mr-service`, `mr-client`, `scripts/demo-local.sh`): `--key value` arguments,
    no external dependencies. The service identity (and its address) is kept in a file; **the relay's onion
    keys were regenerated at every start** (fixed by B20).
19. **Onion key epoch in the handshake.** The client's message starts with the epoch (4 B): `HS_INIT_LEN` goes
    from 1,120 to **1,124 B**; `INTRODUCE2` = 1,204 B; `INTRODUCE1` = **1,236 B**. The epoch enters the
    transcripts, so a key from another epoch does not work.
20. **Onion keys deterministic from seed and epoch** (`RelayOnionSecret::from_seed`): the relay keeps identity
    and keys across restarts and rotates without storing keys. The current and the previous epoch are accepted
    (after two rotations the old key is destroyed). Rotation does not affect circuits already built.
21. **Secrets erased when dropped** (`zeroize`) in layer keys, handshake state, onion keys and the relay seed. A
    reasonable effort, not a guarantee: Rust may leave temporary copies on the stack or in registers.
22. **Directory as a folder** (one file per relay, atomic writes, hidden files ignored); the entry with the
    higher key epoch replaces the older one. The service rereads the folder so it does not keep old keys.

23. **`mr-chain`: pure chain logic**, without Substrate, without `std` and without floating point. Emission,
    bonds, scoring, split, burn, committee and names; every number in `params.rs`. Written from whitepaper v0.1
    and this record, and **checked against v0.4**. v0.5 was not kept: its section 5.8 (simulation) is replaced
    by entries B26–B30 and `examples/economy.rs`.
24. **Supply: 21,400,000 MRMR** (decided 2026-12-25; v0.4 said 2,140,000). Rewards 17,120,000; treasury and
    launch 2,140,000 each. Eras of 1,461 epochs of 24 h: the first emits 8,560,000 (≈ 5,859 MRMR per epoch,
    ≈ 0.41 per block) and the series adds up to the exact total.
25. **Exact integer weight:** `W = ⌊(S²·B³)^(1/5)⌋`, with a 320-bit product. Vectors generated by
    `reference/chain_ref.py`.
26. **The demand cap is per relay, not only overall.** With a global cap, the sublinear weight lets a little
    self-traffic get paid from what others burn. Each relay earns at most 0.9 × what its own traffic burned;
    that way any colluding group loses, whatever the burn.
27. **The committee is elected by measured capacity (probes), not by paid traffic.** With paid traffic, in a
    network of 151 equal relays and a committee of 100, moving 5 % more than the rest with self-traffic bought a
    seat worth about 9 times its cost. Refines 5.7: the "B" of the election is the probes', so their quality
    becomes critical for consensus.
28. **Fixed 10 % burn** of bandwidth fees (decided 2026-12-26). An adaptive 10–50 % burn was tried and did not
    improve relay income (0.987 against 0.990 per MRMR of fees with 10,000 MRMR/day): it only minted and burned
    more. A consequence of B26: after bootstrap, net fees + emission ≤ fees paid (not counting block producers).
    Only the bootstrap emission truly subsidizes.
29. **Much of the emission may never come out.** With 1,000 MRMR/day of maximum fees, in 10 years 3.9 / 4.8 /
    6.5 / 9.0 M of the 13.9 M scheduled are minted with bootstraps of 1 / 2 / 4 / 8 years.
30. **Splitting into many identities is weight-neutral** (0.4 + 0.6 = 1), not unfavourable as 5.7 suggested, and
    it avoids the per-node cap. Against it only the minimum bond and diversity remain.
31. **"Per-client cap" (5.6) not implemented:** it is incompatible with anonymous credits, because nobody can
    know which client issued each credit.
32. **Launch allocation at genesis.** With a one-year cliff on both allocations nobody would have MRMR for a bond.
    The launch allocation releases 10 % at genesis and the rest linearly over 4 years; the treasury keeps the
    cliff.
33. **Names.** One record per label (uniqueness across extensions comes from the structure); a prior commitment
    for every registration, not only for the pair; auction up to 3 characters; a twin claimed late pays the
    remaining time; it is always transferred with the main name.
34. **Rotation with separate processes, verified:** `ROTATE=3`, 8 relays, one service and 8 successive clients
    over about 8 rotations, all connected.

35. **A name's target.** v0.4 (6.1) stored only the 32-byte hash. The version byte is needed too: without it,
    nobody knows which signature scheme to rebuild the address with. `mr-chain` stores the validated address and
    the pallet its 35 bytes (the checksum also catches mistakes when sending it).

36. **Pallets do not copy rules.** The rules live in `mr-chain` as provided methods of a trait (`NameStore`,
    `Bank`); the simulator and the pallet only bring storage and money. The pallets are in `chain/`, a separate
    workspace, so Substrate does not weigh on the rest.
37. **`pallet-mr-names`** (first pallet): no per-epoch sweep (expired = free when queried; any account can settle
    a finished auction), 8 pending commitments per account, bids held in a deposit account that gets the
    existential deposit at genesis. Provisional weights, no benchmarks. Builds for wasm.

38. **Direct payments first, anonymous later** (decided 2026-12-26). Meanwhile the chain shows who pays which
    relay: fine for tests, not for a network with real users. (Resolved by B91.)
39. **Relay identity (`mr-id`, closes C18).** `relay_id = SHA3-256("murimaru-relay-v1" ‖ ed25519 ‖ ml_dsa_44)`.
    The Ed25519 key is the `PeerId`'s. Registering on the chain requires signing with **both** keys a message
    that fixes the chain (genesis hash) and the holder account: nobody can register someone else's relay or copy
    its proof.
40. **`pallet-mr-relays`**: registration, bond, delayed withdrawal and penalty. Completed withdrawals are paid by
    `release`, which anyone can call and which pays the holder. The epoch is `block / epoch_blocks`. Penalties
    are applied by `SlashOrigin` (the administrator in development) until there are misbehaviour proofs.

41. **Direct payment through channels** (`pallet-mr-bandwidth`). The client deposits credits in favour of **one**
    relay and signs vouchers with the accumulated total; the relay cashes in with the latest. Vouchers are signed
    with a key of the channel's own, not the wallet's, and fix the chain and the channel number, which is never
    reused. Closing requires waiting 2 epochs so the relay can cash in. A 3-hop circuit needs 3 channels. Not
    private (B38). (Vouchers are ML-DSA-44 since B88.)
42. **Epoch close in parts:** 25 relays per block in three phases (score, weigh, pay). Data is kept per epoch and
    the split uses a snapshot, so changes during the close do not unbalance it. With 14,400-block epochs about
    120,000 relays fit. A test compares the pallet with the simulator (60 relays, 12 epochs): identical
    balances, scores, committee and reserve.
43. **Building for wasm** needs the `substrate_runtime` flag (`chain/.cargo/config.toml`). Checked on
    `wasm32v1-none` with the three pallets.

44. **Runtime and development node** (`chain/runtime`, `chain/node`), on Substrate's official template.
    (Replaced by B60 and B87.) 6 s blocks with Aura and GRANDPA finality, with fixed authorities.
45. **50-block epochs (5 min) on the development node** (`fast-epochs`), instead of 24 h. Each epoch emits as
    much as a real day, so money runs about 288 times faster. (Since B102 the network kind in the genesis
    decides it; `fast-epochs` is gone.)
46. **A genesis with no extra money:** only what the launch allocation unlocks exists (214,000 MRMR); the pallets'
    existential deposits come from there too. In development Alice receives the launch allocation and Bob the
    treasury.
47. **The proof of possession travels as a bounded list**, not a fixed array: polkadot.js does not handle arrays
    of more than 2,048 elements.
48. **End-to-end test** (`chain/e2e`): starts the node, registers relays with `mr-relay`, pays with vouchers,
    registers a name and waits for an epoch to close. All good on 2026-12-26.

49. **Node without DNS and without emojis.** litep2p did not start if `/etc/resolv.conf` had no servers; the
    node fell back to libp2p (since B101 litep2p starts anyway, and libp2p is no longer an option). The emojis
    are written inside Substrate's libraries; `chain/node/src/logging.rs` removes them from each message.

50. **The smallest unit is the valenaru**, abbreviated **val** (lower case, like "sat"; plural, val):
    1 val = 0.00000001 MRMR. The chain goes from 9 to **8 decimals**; the maximum supply is
    2,140,000,000,000,000 val. Prices and fees keep their value in MRMR: the credit of 1 MiB per hop costs
    10,000 val. `mr_chain::Amount` reads and writes amounts in both units. The test coin uses the same scale.
51. **Relay contact details on the chain** (closes C12). `announce` publishes the address, key epoch and the
   **whole** onion keys (1,216 bytes), not a hash: asking a third party for them would reveal where a circuit is
   going to pass. Only the holder publishes, the epoch never goes back and everything is erased with the relay.
   24 h rotation, with the previous key still accepted.
52. **Payment per circuit.** Each relay gives 32 free cells, enough to build the circuit and pay; after that it
   carries only what was paid and, if it runs out, closes it. The voucher travels in one more cell (`Pay`),
   encrypted for that hop. Payment is in advance, 1 credit (819 cells; 780 since the 1,344-byte cells of B96) at a time, renewed below 512. Cells in both
   directions count. Whatever a circuit paid and did not use is lost.
53. **Who pays for what.** A rendezvous has two halves and each side pays its own: the site also spends. That is
   why there is a maximum of 64 visitors at a time. **Open:** someone can make a site spend about 3 credits per
   fake introduction; a proof of work or a payment in the introduction is needed.
54. **Download window.** The site does not leave more than 256 cells unconfirmed: without that limit, the
   visitor's relays would carry more than was paid and cut the circuit in the middle of a download.
55. **Cashing in costs.** A `redeem` pays a fee of 102,708 val and each credit yields 9,000 to the relay: below
   about 12 credits it loses money. By default it cashes in from 256 credits (a 4.5 % fee), or from 16 if the
   client is closing the channel. The demo cashes in one at a time so it shows, at a loss.
56. **Dropped links close circuits.** Before, a circuit through a relay that went down stayed silent: a visit with
   one of six relays down took almost two minutes; now about 16 s. The client also avoids relays that did not
   answer for 10 minutes.
57. **A link is identified by its `PeerId`, not by the directory.** With a changing directory, a neighbour's
   identifier could change with circuits open and lose them.
58. ~~**The epoch seed comes from the genesis**~~ (resolved in B89), so it was predictable: an attacker could pick
   identities that fall next to a site's descriptor in a future epoch.
59. **Direct payments are not private.** The chain shows which account opened channels with which relays and
   when. Together with timing, that weakens the visitor's anonymity. (Resolved by B91.)

60. **The committee produces the blocks** (`chain/pallet-mr-committee`). An elected relay produces if it
   registered **block keys**, distinct from its own and from the account's, created in its node and never
   leaving it. No `pallet-session`: there the holder account rules, and here one account can have several relays.
   (BABE and GRANDPA were replaced by Aura and own finality in B87.)
61. **One-hour sessions** (one minute in development). The set is announced one session ahead: a change takes
   between one and two.
62. **Bootstrap and continuity.** Fixed authorities produce until the committee gathers `min_committee` relays
   with keys (20, provisional; 4 in development; 5 on TesutonettoWAN). After that they do not come back. If relays
   are missing later, the previous set stays: an old committee is better than a stopped chain.
63. **One vote per member in finality.** Weight has no cap per bond, so with weighted votes a single huge bond
   could pass one third and stop finality.
64. **Double signing is punished automatically:** 20 % of the bond and 30 epochs of suspension, with the proof
   sent by any producing node that sees it. Changed keys are remembered for the unbonding period. Each offence
   is always attributed to the same epoch, so it is not punished twice. **Practical consequence: the same block
   keys must never be on two nodes at once.**
65. **Whoever does not produce is set aside, without a fine,** until the next election: when 15 blocks were due
   and none was made. Time when the whole chain was stopped does not count.
66. **Fees go to the producer** (closes C21): to the holder of the relay that made the block. Fees of blocks by
   the bootstrap authorities are burned.
67. **Discarded blocks.** With several producers there may be two blocks at the same height. The client retries
   reads and, if a freshly opened channel changes number, payer and payee correct it.

68. **The committee measures** (`mr-chain/src/audit.rs`, `mr-node/src/probe.rs`). Each committee relay is an
   auditor of the epoch and measures all the others. Refines 5.4: no separate group is drawn, because a small
   group is easier to capture than the whole committee (with a third of the committee in bad hands, a draw of 15
   ends with an honest minority almost 1 time in 10). The administrator can no longer submit measurements.
69. **How it measures.** Three simultaneous circuits with the relay **in the middle** and random neighbours; the
   last hop returns what it receives (`Echo`, a new cell). Each probe uses another link identity and pays like
   anyone. Speed is measured once per epoch and availability about 24 times.
70. **Sealed votes and median.** Commitments until 80 % of the epoch; then the readings are opened. Not naming a
   relay counts as zero and nobody gives an opinion on itself. If no more than half the auditors finish, scores
   stay as they were.
71. **Measuring is paid with blocks:** a committee member who does not open its readings loses what it was due
   for that epoch's blocks. No separate emission or treasury (5.4 proposed funding it from the treasury).
72. **Audit bootstrap.** Genesis accounts measure until the first committee of `min_committee` relays, and do
   not come back.
73. **Diversity = 1 / reachable relays in the same network** (/24 in IPv4, /32 in IPv6; non-IP addresses form a
   single group). Simpler than the latency coordinates of 5.5, which remain pending.
74. **Known measurement limits:**
   - Several relays on different networks but one shared connection are measured one at a time, and each seems
     to have all of it.
   - With direct payments, a relay can recognise the auditor by the account that opened the channel and serve it
     better. (Resolved by B91: auditors pay from Himemaru.)
   - A lazy auditor can repeat the previous epoch's public readings. It does not change the median if the others
     measure, but it gets paid without working.
   - Whoever controls more than half the committee decides the measurements, and with them the next committee.
   - In small networks the auditors coincide on one relay and see it slower than it is.
   - At most 2,048 relays are measured per epoch. With 1,000, each auditor spends about 3.6 MRMR per day on probes
     and keeps about 102 locked in channels (recoverable). An estimate, not a measurement.
75. **Per-relay speed cap** (`--max-speed`) and automatic **reconnection** if the node restarts.

76. **The browser goes in through an HTTP proxy** (`murimaru proxy`, `chain/client/src/proxy.rs`) on
   `127.0.0.1:4321`, like I2P's. It only leads to `.muri`, `.maru` and `.muri32` addresses; anything else is
   refused on the machine with a page explaining that the network **has no exit nodes**. It does not tunnel
   https either: sites do not use it and nobody would sign a certificate for them. Pages are served with the
   content policy `visit` already used, so they cannot request anything outside their own site, which would give
   away the viewer. Each site goes through its own circuit with another link identity, and closes the circuit
   after 10 minutes without requests.
77. **Panel** on `127.0.0.1:3210` (`chain/client/src/panel.rs`), in the style of the i2pd console: network status,
   relays with what the committee measured, visited sites and payment channels. Read-only. So that a site's page
   cannot read what is being visited, the `Host` must be the panel's own and any request coming from another page
   is refused (`Sec-Fetch-Site`, `Origin`, `Referer`).
78. **Panel and proxy pages in English and Spanish**, like the project website: English by default and Spanish
   with `?lang=es` (menu links carry it, so it is chosen once) or `--lang es` for the whole program, the only way
   to choose it on the proxy's error pages. `Accept-Language` is ignored: whoever uses the program chooses the
   language, not their browser. The panel paths are `/relays`, `/sites` and `/channels`; the old Spanish paths
   still work. (Since B103 the terminal messages are English by default too.)

79. **Post-quantum accounts** (`mr-account`, `chain/runtime/src/signature.rs`). Transactions no longer sign with
   sr25519: they sign with Ed25519 and ML-DSA-44 together, like relays (B39), and each signature is required on
   its own. The account is SHA3-256 of both public keys, so it is still 32 bytes and the pallets do not change;
   each transaction carries the keys next to the signature: scheme ‖ keys ‖ signatures, 3,829 bytes in a single
   bounded list. A struct with fields does not work: Polkadot.js does not read fixed arrays of more than 2,048
   elements, and with a struct it takes unsigned transactions for signed ones and stops showing blocks. The
   first byte (scheme 0) leaves room for other schemes. Verifying takes 156 µs native and 585 µs inside wasm
   (measured), and 600 µs of fixed weight is charged per transaction. Polkadot.js can no longer sign: `murimaru`
   signs, and the `chain/e2e` test signs with `@noble/post-quantum`. Development accounts (`//Alice`) are derived
   from their name and their identifiers are fixed in the genesis; a Rust test and the JavaScript test check
   they match.
80. **Own addresses** instead of SS58: `T` + base32(account ‖ checksum ‖ version) on the main network and `tT` on
   test networks (56 characters after the prefix). The version enters the checksum, so one network's body with
   the other's prefix does not pass; since base32 ignores case, the network is also recognised by length (57 or
   58). `H` and `tH` are for Himemaru. `murimaru send` also accepts SS58, for compatibility. (Since B102 the
   network kind is read from the chain, not inferred from "Live".)
81. **Fees with the new signature:** a transfer costs about 0.0021 MRMR (before, about 0.0003), because of the
   verification weight and the signature bytes. (Lowered by B86.)

82. **6-second blocks, decided.** They came from the Substrate template; confirmed. Epochs stay at one day
   (14,400 blocks).
83. **The public testnet restarts every 8 epochs** (8 days, 115,200 blocks), so nobody uses it as free hosting
   with a worthless coin. To do with the public testnet (done in B102):
   - Each restart is a new numbered chain with its own genesis. The previous one stops accepting blocks at its
     end, and the node and `murimaru` move to the next on their own: everyone computes the same new genesis
     without coordinating. The state is not emptied inside the same chain, because the committee producing the
     blocks is part of that state.
   - tMRMR come from a faucet with a daily cap.
   - The program starts on the main network; the test one is asked for on purpose and the panel marks it.
   - What also curbs abuse: on the testnet relays earn nothing of value, so they will be few, slow and offer
     little anonymity.
84. **The Himemaru reserve (stage 3), done** with the MatRiCT+ engine of `xian-matrict` (commit `ae0e2d3`),
   copied into `mr-matrict/native` with its licences (MIT and 0BSD) and its provenance in `NOTICE.md`. The wrapper
   reproduces Xian's conformance test byte for byte. Fixed profile: 2 notes spent, 2 created, hidden among 50
   pairs (100 notes) chosen by the wallet.
   - **The node verifies, not the runtime:** the engine is C and does not build to wasm; the runtime calls
     `himemaru-host` (`verify_spend`, `check_coin`, `valid_key`). Verification is integer-only and deterministic.
     A node without those functions cannot run the runtime.
   - **Three records** (`mr-himemaru`): deposit (amounts in the clear, up to 16 notes), payment (amounts encrypted
     with ML-KEM-768 and ChaCha20-Poly1305) and withdrawal (the first note is opened and paid to an account). A
     payment is 97,124 bytes.
   - **Serial number = SHA3 of a single-use ML-DSA-65 key**, which signs the whole record with the genesis and its
     place, as in Xian: nobody can reuse a proof or redirect a withdrawal.
   - **Invoices instead of fixed addresses:** `H…` / `tH…` with the note key and the ML-KEM key; about 7,600
     characters, good for one payment. Lattice keys do not derive like curve keys, so a short fixed address will
     need an invoice service (over the private network, later).
   - **Keys come from the account seed**: with the account file everything is recovered; the wallet finds its notes
     by walking the reserve and comparing keys.
   - **Turnstile:** the reserve counts what the notes back (`Hidden`); a larger withdrawal is refused. If the
     cryptography failed and someone created amounts out of nothing, they still could not take out more than went
     in.
   - **Root can pause the reserve.** Himemaru is testnet-only until an independent review (Xian does not use it on
     its main network either: the optimised sampling has no anonymity proof).
   - **Fee:** a payment or withdrawal costs about 0.031 MRMR (B86).
85. **Known Himemaru limits**, to decide:
   - Whoever signs a payment or withdrawal (and pays the fee) is visible. The fee needs to be paid from the
     reserve. **Solved for payments to relays** with funding spends (B91); a payment to an invoice needs the proof
     to admit a public fee.
   - A spend always uses two own notes: whoever received a single payment cannot spend it until receiving another
     or depositing. And each payment leaves one note less (spends two, gets one back as change). For relays the
     purses ease it: one spend covers many channels, and closing them returns a note (B91).
   - **Deposits are public and say which account their notes come from.** If a wallet spends two notes of the
     same deposit together, the pair stands out among the 50 random pairs. Decoy pair selection has to imitate
     real pairs; to be designed together with the review.

86. **Lower fees, with measured weights** (asked: a private payment around 0.03 MRMR). Before, a payment cost
   0.043 MRMR: 0.0205 of declared computation, 0.0101 of bytes and 0.0126 of "decoding".
   - Himemaru weights as measured on the node, with margin: verify 12 ms (measured 10.4), single-use signatures
     and record hash 3 ms, coin 0.15 ms (measured 0.08), key 0.02 ms (measured 0.002).
   - Decoding is charged at 30 ns per byte instead of Substrate's generic 124.5: copying and hashing a byte inside
     the runtime costs a few ns. The other extension weights stay the same.
   - Result measured on the chain: payment or withdrawal 0.031 MRMR; deposit of 16 notes 0.025 (before 0.059); of
     2 notes 0.0048 (before 0.0094); public transfer 0.0017 (before 0.0021). Unit prices unchanged. All
     provisional until the benchmarks.

87. **Post-quantum-only consensus** (asked: full replacement instead of hybrid). BABE (sr25519) and GRANDPA
   (Ed25519) are gone:
   - **ML-DSA-44 block key** (`mr-block-key`) with Substrate's types. Substrate's keystore does not know ML-DSA, and
     a 1,312-byte key does not fit in a file name: the node wraps it and keeps those keys in `keystore/ml-dsa/`,
     with the hash in the name. Two node functions let the runtime generate and sign (session keys and their proof
     of possession). `//Alice` and the like are derived without a phrase, so the genesis can compute them in wasm.
   - **Production: Aura**, 6 s turns, with an order shuffled at the start of each session. Who is next is known in
     advance (there is no mature post-quantum VRF), so the next producer is easier to DoS.
   - **Own finality** (`pallet-mr-finality`, Casper FFG): a checkpoint every 50 blocks (5 in development); votes
     (justified source → target) enter as transactions without an account; with more than two thirds the target is
     justified and, if it is the next one, the source becomes final. One member, one vote. Final after 5–10
     minutes instead of seconds; meanwhile the longest chain rules.
   - **Punishments with ML-DSA proofs:** two blocks in the same turn (`report_double_block`) and two contradictory
     votes, at the same height or surrounding (`report_equivocation`): 20 % of the bond. The node detects and
     reports them on its own.
   - **Space cost:** a seal takes 2.4 KB (about 36 MB per day) and votes, with a full committee, about 80 MB per
     day more (they stop entering once two thirds is reached). Without post-quantum aggregate signatures there is
     no way to shrink it; the checkpoint interval is the knob.
   - There was no more BABE randomness for the epoch seed (B58): solved by B89.

88. **Payment channel vouchers with ML-DSA-44** (before Ed25519). The channel key is ML-DSA-44 alone (not hybrid:
   it is single-use per channel and relay), derived from the wallet seed. A voucher is 2,436 bytes (channel, total
   and signature), so it travels in **two `Pay` cells** with index and count (`mr_cell::pay_chunks`, up to 4
   pieces), and the relay assembles it before checking it. Per mebibyte, 2.4 KB of voucher is sent: 0.24 % more
   traffic. **With this nothing classical is left in Murimaru** except the deliberate hybrids (accounts and relay
   identity, which also sign with Ed25519, and the circuit key exchange, which combines X25519).

89. **Epoch seed by commit and reveal of the committee** (`pallet-mr-beacon`), instead of the genesis one (B58)
   and BABE's VRF, which no longer exists (B87). Each epoch, committee members commit in the first half (hash of a
   secret, signed with the ML-DSA block key) and reveal in the second. At the start of epoch `E`, the seed of
   `E + 1` is the hash of `E`'s seed with the secrets revealed in `E − 1`: it is known a day before use, as in Tor,
   so sites publish in time. The secret is the hash of a deterministic ML-DSA signature over the epoch, so the
   node recomputes it without storing it. **Known limit:** whoever does not reveal chooses between two possible
   seeds (with `k` members agreeing, among `2^k`), as in RANDAO. Removing that bias needs a VRF or a secret shared
   by the committee.
90. **Committing and not revealing costs reward, not bond** (asked). It is almost always a node that restarted or
   lost its connection, so the bond is not touched. When the seed is fixed, it shows who committed and stayed
   silent: that relay loses its producer reward for the current epoch (`Forfeited`, like someone who does not
   measure) and is left out of the next committee (`Benched`, like someone who does not produce). Not committing
   gives no advantage and costs nothing. The node reveals as soon as the second half starts and retries every 10
   blocks. Bias is still possible, but it costs a day of reward each time and is visible.

91. **Relays are paid from Himemaru by default** (asked). From the Terumaru account only on request
   (`--pay-from terumaru`). Without private balance it does not fall back to the account: it warns and does not pay.
   - **Purses** (`pallet-mr-bandwidth`). A new kind of Himemaru spend, the **funding spend** (`mr-himemaru`, type 4,
     same length as a withdrawal), opens its first note in favour of a 32-byte fingerprint (`purse_binding`: purse
     key, refund key, credits) instead of an account. The chain creates a purse with those credits, controlled by
     an ML-DSA-44 key of its own. With the purse, channels are opened (up to 8 per request), topped up and asked to
     close, with requests signed by that key and numbered.
   - **Nobody signs with an account.** Funding spends and requests go unsigned (`ValidateUnsigned`). The funding fee
     (0.031 MRMR, the same as a signed private payment) comes out of the same spend and goes to the block producer.
     Each request burns 2 credits, plus 2 per channel it opens: that curbs abuse without an account paying.
   - **This solves the fee and the single note of B85 for payments to relays.** One spend (two notes) funds credits
     for many channels and top-ups; the wallet funds 16,384 credits (1.6384 MRMR) at a time.
   - **Refund without being online.** What is left in a channel returns to its purse when it closes. When the purse
     closes, what it holds returns to Himemaru as a new note with its own key set aside when opening it (nobody else
     can use it). The chain mints the coin with an opening it publishes (node function `himemaru::mint`,
     deterministic); the amount was already public.
   - **What shows.** That a purse pays certain relays and how much, and that its channels belong to the same person.
     Not whose it is. The wallet uses a new key for each purse. A purse per circuit would link less, but each funding
     spend weighs about 100 kB and a 10 ms proof.
   - **Also the default for sites and auditors.** A site paying from its account links its owner to the relays of its
     hidden service. An auditor paying probes from its account gives them away: the measured relay could recognise
     them and behave better only with them. In the demos, relays and the proxy pay from the account explicitly.
   - **The pool verifies each funding spend's proof** (10 ms): without an account, it is the only way to keep fake
     funding spends out. A purse request costs one ML-DSA-44 verification (0.8 ms).

92. **What is not split from the emission is added to the next epoch's demand part** (asked; closes C-20). It is
   only earned with paid traffic, capped by what each relay burns; what is not earned either goes on to the next.
   Total emission still never exceeds the schedule, and the burn cap still prevents getting paid with own traffic.
   Producers and probes earn the same as without the carry (`tests/economy.rs`). Splitting it like the whole
   emission was tried first and discarded: with little demand it ended up mostly with producers and probes. With
   little demand, the carry grows and waits for real demand.
93. **214-epoch bootstrap** (asked; closes C-15): about seven months, for the 21.4 million. Before, 730 (B29). With
   a shorter bootstrap, less emission goes out through probes and the network depends sooner on real demand.
94. **Decided, to do:**
   - **Himemaru viewing keys: optional.** To show one's own payments without being able to spend them.
   - **MatRiCT+:** permission will be asked of Monash University. If refused, Himemaru's engine changes.
   - **Circuit handshake: stays hybrid (closes C-13).** ML-KEM alone was considered and dropped: the hybrid holds
     as long as either part stands, and post-quantum alone would save about 32 bytes. ANSSI and BSI recommend it.
   - **Against tagging, both defences (closes C-14):** wide-block encryption of each cell and a per-hop MAC chain.
   - **Link between nodes with X25519MLKEM768 (closes C-17).** Hybrid, like the circuit handshake.
   - Store parameters (C-11): set later. `params.rs` values (C-19): kept as they are for now.
95. **Network prefix 214 in the SS58 registry** (asked; closes C-22). It is how polkadot.js and Substrate tools
   write accounts; Murimaru's addresses stay T/tT and H/tH. 214 was free in `ss58-registry` 1.51.0. It still has to
   be requested in Parity's registry before mainnet.

96. **Against tagging: wide block and per-hop MAC chain, together** (asked; carries out B94). It is the Sphinx
   scheme, with a per-hop tag also over the content.
   - **Wide block.** Each cell's content is encrypted per hop with LIONESS (Anderson and Biham), with BLAKE3 as
     stream and as hash. One changed bit turns everything the next hop sees random: an accomplice can neither undo
     the mark nor recognise it.
   - **MAC chain.** The cell carries 4 tag slots of 16 bytes. Forwards, each hop decrypts its slots, checks the first
     (its tag, covering the content and the slots that follow), shifts the rest and puts padding of its own at the
     end; the client builds the slots knowing that padding. Each tag depends on the previous one of the same layer:
     a cell that was touched, replayed or reordered is detected by the next honest hop, which closes the circuit
     both ways, and no later cell is valid again. Backwards, each hop puts its tag first and whoever originated the
     circuit checks it.
   - **Slots permuted per hop** (8-round Feistel with position and counter as tweak): a marked slot comes out random
     after an honest hop. Behind its tag, the destination only sees noise and padding: it does not know how many
     hops there were.
   - **The destination's tag covers only the content.** After a splice the trailing slots are lost, and there is
     nobody behind the destination. One byte tells the two kinds of tag apart.
   - **1,344-byte cells** (before 1,280): the slots take 64 and an introduction (1,236) has to fit. Payload
     1,262 bytes. A cell crosses at most 4 layers, so a circuit has at most 3 hops plus the end-to-end layer.
     Network protocol `/murimaru/cell/2`.
   - What remains, as in every network of this kind: a relay can cut or delay a circuit and another notice it.
   - `reference/circuit_ref.py` and `rendezvous_ref.py` implement it separately, in Python.

97. **Link between neighbours: TLS 1.3 with X25519MLKEM768** (asked; carries out B94, closes C-17). Before, Noise
   with X25519, classical.
   - `mr-net/src/tls` is a copy of `libp2p-tls` 0.6.2 (MIT) with one change: the rustls provider offers and accepts
     only X25519MLKEM768. `libp2p-tls` builds its configuration internally with ring's classical groups and does
     not let them be changed; rustls's `aws-lc-rs` provider has the group, but requires building C.
   - The group (`tls/kx.rs`) is pure Rust, with `ml-kem` and `x25519-dalek`, the same libraries as the circuit
     handshake. It follows `draft-ietf-tls-ecdhe-mlkem` (code 0x11EC): the client sends the ML-KEM key and then the
     X25519 one, the server the ciphertext and then its X25519, and the secret is ML-KEM ‖ X25519. A test (ignored
     by default, because it needs OpenSSL 3.5) checks interoperability with OpenSSL both ways.
   - Protocol `/murimaru/tls-mlkem/1.0.0`. A peer offering only classical groups gets no link.
   - It protects the link's confidentiality (circuit identifier, direction): what is recorded today cannot be read
     with a quantum computer. (Authentication became hybrid in B100; the chain's p2p network in B101.)

98. **Rule: no classical public key alone** (asked). Every key exchange and every signature is hybrid or pure
   post-quantum. Symmetric crypto (BLAKE3, ChaCha20, AES) stays as it is: a quantum computer only halves its bits.
   Because of this rule, requiring `wss://` to reach a node (classical TLS) was discarded. Still to fix at the time:
   - ~~**Link authentication between nodes**: only Ed25519 (the `PeerId`)~~ **done** (B100): also signs with
     ML-DSA-44.
   - ~~**The blockchain's own network**: the Substrate node's classical Noise (B97)~~ **done** (B101): only
     `litep2p`'s Noise needed patching, not `sc-network`.
   - **The program's access to the node over `ws://`**, unencrypted: solved by access over the Murimaru network
     (B99).

99. **Reaching the chain over the Murimaru network, in two steps** (asked, option A). `--node` accepts the `.muri32`
   address of a site that publishes access to a node (`murimaru service --node-rpc yes`). To pay relays one has to
   reach the chain, and to reach the chain one has to pay: the 32 free credits of a circuit (~40 kB) were measured
   to be enough neither to read the metadata (~130 kB) nor to send the transaction that funds a purse (~200 kB).
   So:
   1. **Bootstrap gate.** A relay from the fixed `--bootstrap` list (`relay ...` lines, which the relay prints when
      started with `murimaru relay --gateway yes`) lets traffic through to its node over a one-hop circuit, free but
      capped: 10,000 cells per circuit (~13 MB, `FREE_GATE_CELLS`) and 64 circuits at a time. `Gate` cells (command
      21). Through it the relays and epoch seeds are read and an **access purse** is funded from Himemaru.
   2. **Node site.** The access purse pays for the circuits towards the node's site. Everything else, including
      funding the purse used for browsing, goes that way. The gate relay sees the IP and the access purse; the node
      sees neither.
   - The two purses use different keys and channels (context "(access)"): the chain cannot link them.
   - The pipe: the program talks to a local `127.0.0.1` port and the bytes travel as `Pipe` messages of the site
     protocol, with the same window as pages. If the circuit is cut, another is built on its own.
   - X25519MLKEM768 links and hybrid handshake in both steps: B98 holds.
   - **Private balance is needed** for the access purse. Whoever has no notes yet has to fund them another way the
     first time.
   - Later: verified bootstrap relay lists (light-client proofs with ML-DSA finality) instead of only the fixed list.

100. **The link between neighbours is also authenticated with ML-DSA-44** (closes the first item of B98). Before,
   each side only proved its `PeerId`, which is Ed25519: with a quantum computer it could be forged to impersonate a
   relay. Now, after the TLS handshake, each side sends its ML-DSA-44 key and a signature over 32 bytes exported from
   that session (`EXPORTER-murimaru-link-v1`), with its role (caller or called) inside what is signed: the signature
   is useless on another connection or sent back the other way.
   - Nothing new has to be registered: the certificate's Ed25519 key and the ML-DSA key form the `relay_id`
     (`mr-id`), which the chain already registered with both signatures. If the other side is a relay of the
     directory, it has to give exactly that `relay_id`; if not, the link is cut.
   - A neighbour not in the directory (a client, which has no identity to prove) also sends its proof, but it is not
     compared with anything.
   - It costs one ML-DSA-44 signature per connection and about 3.7 kB each way.
   - To impersonate a relay one now has to break Ed25519 **and** ML-DSA-44, as in registration.

101. **The blockchain's network is hybrid too** (asked; closes B98). The node uses only `litep2p`, with a patch at
   the end of its Noise XX (`chain/patches/litep2p-0.18.0.patch`, module `crypto/noise/pq.rs`):
   - **Secrecy.** After Noise, and inside its encrypted channel, the caller sends a fresh ML-KEM-768 key, the called
     side encapsulates, and both directions switch to keys derived from that secret and from
     T = SHA-256(domain ‖ handshake hash ‖ ek ‖ ct). Since ek and ct travel encrypted with the X25519 keys, reading
     the traffic requires breaking X25519 and also ML-KEM-768.
   - **Identity.** Each side signs T with an ML-DSA-44 key derived from the seed of its Ed25519 node key (like relays,
     `mr-id`). The two keys form the **hybrid node identifier**, which the node shows at start-up ("Hybrid node
     identifier").
   - **Which identifier is accepted** (`node/src/pq_peers.rs`): bootnodes go in the chain spec with theirs (property
     `pqBootnodes`, `{ "<PeerId>": "<hex>" }`) and it has to match. Everyone else is noted the first time in
     `pq-peers.txt` (the node's `network` folder) and if they come back with another, they are cut off, like SSH's
     `known_hosts`. The gap is the first contact with a node that is not a bootnode: the worst an impostor can do is
     isolate you, because blocks and finality are already signed with ML-DSA.
   - **Protocol** `/murimaru/noise-mlkem/1` instead of `/noise`: a node without the patch does not negotiate.
   - **Out:** the (classical) libp2p network backend can no longer be chosen, and neither can WebRTC (its DTLS is
     classical). Incidentally, litep2p starts even if the system has no DNS configured, which was what forced the
     fallback to libp2p.
   - **Cost:** one ML-KEM exchange and two ML-DSA-44 signatures per connection; about 9 kB more handshake.
   - **How it is built.** The repository does not carry the copy of litep2p, only the patch. `scripts/patches.sh`
     takes the exact original from crates.io (from cargo's cache or downloading it), checks its SHA-256, applies the
     patch and leaves it in `chain/vendor/`, which `[patch.crates-io]` points to. Run it once before building the
     chain (the demos do it on their own). If litep2p is ever upgraded, the patch is redone for the new version.

102. **TesutonettoWAN (tMRMR1), the first public testnet** (asked). The next, stable one will be TesutonettoTSUU
   (tMRMR2). B83 is carried out like this:
   - **Rounds by the clock.** Each 8-day round is a new chain. Its genesis carries the round number and the end time
     (`pallet-mr-network`), so each round has its own genesis hash. From that time on no block is valid and the chain
     stops. The node computes from the clock which round is running (`node/src/test_network.rs`), builds its genesis
     and, 30 s after the end, restarts itself on the next. Everyone computes the same genesis without coordinating.
     `murimaru` in long-running mode (relay, site, proxy, faucet) notices the genesis change and restarts too. The
     program's state was already kept separately per genesis.
   - **One runtime for everything.** The network kind (main, test, development) goes in the genesis and the
     parameters follow from it: `fast-epochs` was removed. Development: 50-block epochs, committee from 4. Test:
     one-day epochs, committee from 5 relays, 15 tMRMR1 bond, and the launch allocation goes to the admin (the Sudo
     key), which feeds the faucet. The program reads the network kind from the chain: before, a "Live" chain was
     taken for the main network.
   - **A single authority at first:** the project's VPS produces, votes and measures until there is a committee. Its
     ML-DSA-44 block key comes from `murimaru-node block-key --keystore-path …`. The operator always uses the same
     `--keystore-path` and the same `--node-key-file`, because each round has its own chain folder and the bootnode's
     PeerId and hybrid identifier cannot change.
   - **The template** (`chain/node/tesutonetto-wan.json`) is built into the node: name, ticker, start of round 1,
     authority, admin, auditor and bootnodes with their identifier. While it has "FILL" markers, the node refuses to
     start `--chain tesutonetto-wan`. To try another: `--chain tesutonetto-wan=<file>` (accepts `round_minutes` to
     watch a round change locally).
   - **Faucet:** `murimaru faucet`. A page with one field: 20 tMRMR1 per address per day and up to 3 requests per IP
     per day (in memory). It only runs on a test network.
   - **Volunteer guide**, in English: `docs/tesutonetto-wan.md`.
   - **The awkward part of restarting:** each round balances go back to zero, so volunteers have to ask the faucet
     again for the relay bond. TesutonettoTSUU will not restart.

103. **The code, in English** (asked). So volunteers anywhere can read and review it:
   - **Names, comments and code documentation**, in every crate, the pallets, the runtime, the node, `murimaru`, the
     e2e test, the demos and the Python references. "Bolsa" is *purse* everywhere in the code (calls `open_purse`
     and `fund_purse`, storage `Purses`); the client's Himemaru wallet is now `PrivateWallet`. Test keys use English
     names (`//One`, `//Two`…).
   - **Program messages:** English by default; `murimaru --lang es` (or `MURIMARU_LANG=es`) gives them in Spanish,
     like the panel and proxy pages. Libraries and the node, English only.
   - **Files** with English names: in the data folder, `account`, `bootstrap`, `channels.seed`, `relay.seed`,
     `service.seed`, `invoice-N.txt`, `in-use`; the default folder is `./murimaru-data`; the node notes its peers in
     `pq-peers.txt`; the patch script is `scripts/patches.sh` and the patches live in `chain/patches/`. Since nothing
     is launched, nothing is migrated: an old data folder is renamed by hand (`cuenta` → `account`) or created anew.
   - **Key derivation labels** (purse, channel, LIONESS, slot padding) changed to English with the rest: keys derived
     from a seed are not the ones from before.
   - This file and the README stayed in Spanish; later they were made bilingual (B105).

104. **Review before TesutonettoWAN: memory and resources that grew without bound** (asked, quick look).
   - **Relay descriptor store:** once full (4,096 positions) it refused everything new forever, because old positions
     were never erased. Now it drops the oldest.
   - **Data ending at a relay** (`exits`): nobody read it in `murimaru relay` and the queue had no cap; anyone could
     fill the relay's memory. Queue of 256; what does not fit is dropped.
   - **Bootstrap gate:** when a circuit closed, the connection to the node stayed half open and its task kept running;
     now it is cut completely. **Node pipe** (`--node-rpc`): a visitor that stops confirming no longer makes the
     answer queue grow (cap of 4,096, then the pipe is cut).
   - **Faucet:** drops anything older than a day every 10 minutes; takes the last address of `X-Forwarded-For` (the
     one our own proxy adds; the first is chosen by the client and could bypass the per-IP limit); in IPv6 it counts
     by /64.
   - **Local HTTP servers** (proxy, panel, visit, faucet, pipe): a failed `accept` (for example, out of file
     descriptors) closed the proxy and the panel silently, or left the faucet spinning at 100 %; now it waits and
     carries on. The request head has to arrive whole within 30 s (before, 30 s per read).
   - **Node:** the peer record (`pq-peers.txt`) notes up to 20,000; whoever connects with new keys every time can no
     longer make it grow without end.

105. **Documentation in both languages and whitepaper 1.0** (asked). `README.md` and `DECISIONS.md` in English,
   `README_es.md` and `DECISIONS_es.md` in Spanish, with the same entry numbering. `DECISIONES.md` is gone.
   Whitepaper 1.0 (`docs/murimaru-whitepaper-v1.0.md`, in English) replaces v0.4 and v0.5 (which was not kept): it
   describes what the code does, with each number taken from `params.rs`, the runtime or this record, and states the
   known limits and what is missing.

106. **`murimaru` with no setup** (asked). Checking a balance on TesutonettoWAN took an SSH tunnel and a fight with
   the node's `Host` filter. Now:
   - **Data folder `~/.murimaru` by default** (or `MURIMARU_DATA`; `--data` still wins).
   - **Without `--node`**, the program uses the node on this machine if its port answers. If not, it reaches the
     network it knows by name (`--network`, TesutonettoWAN by default while there is no main network) through
     the **bootstrap gate** of one of its relays: only the first step of B99, X25519MLKEM768 links and a hybrid
     handshake. The gate relay sees the IP and what is asked; for more privacy, the second step (the node's site)
     is still there with `--node <address>.muri32`.
   - **Where the gate's keys come from.** The one-hop circuit needs the relay's address and onion keys, which
     rotate daily. The network's faucet serves them at `/relays.txt`, read from the chain, over Cloudflare's
     HTTPS. That TLS is classical, but nothing in the list is trusted: the program only uses relays pinned in its
     code by `relay_id` (`chain/client/src/networks.rs`), and the link proves which relay is at the other end
     (B100). A forged list can make the connection fail, never send it elsewhere. B98 holds.
   - **The gate and the node's site set the `Host`** of the first request to the node's own: a node that is not
     in development mode refuses any other, and the client wrote that of its local port.
   - **The faucet tops up accounts each round** (`--fund tT…=100 MRMR`), so the server's own gate relay can
     register again when balances start from zero.
   - **Amounts show the chain's coin name** (`tMRMR1` on TesutonettoWAN, from `tokenSymbol`), and `--amount`
     accepts it.
   - Only the client changed: the runtime and the genesis did not.

107. **Block explorer** (asked). `murimaru explorer` serves pages for anyone to read, in English or Spanish
   (`?lang=es`), with the look of the panel:
   - **Blocks**: the latest twenty, then each block with its time, whether it is final, its transactions (who
     signed each one as a `tT…` address, whether it went through, its fields) and its events. Accounts, amounts
     with the chain's coin name and block hashes are shown as such and link where they belong.
   - **Accounts**: balance, held funds, transactions sent, relays and names held. Payments made from Himemaru do
     not appear: they say neither who pays nor how much, and the page says so.
   - **Relays**: bond, holder, what the committee measured in the latest epoch, and whether each one is in the
     committee, active, without a published contact or suspended. **Names**: what each one points to, holder and
     expiry. A search box takes a block number or hash, an address or a name.
   - **It only reads**: GET and HEAD, no forms that change anything, nothing signed. Everything on it is already
     public on the chain, so it can be published behind an ordinary HTTPS proxy (on TesutonettoWAN,
     `explorer.murimaru.xyz` through Cloudflare, like the faucet). The node's RPC stays closed: the explorer
     reads it from the same machine.
   - It follows the rounds of the test network like the faucet (B102), and keeps block summaries in memory (at
     most 2,000). Only the client changed.

108. **Any open gate, from a signed list, checked against the others** (asked: grow like Tor). B106 pinned the
   gates by `relay_id`, so every new gate meant a new build. Taking every relay from `relays.txt` was not
   enough: a gate is also the node that answers, so a dishonest one could show false balances or drop
   transactions, and a testnet relay costs nothing to register. Now:
   - **The faucet probes** every registered relay every 10 minutes, as a client would: one-hop circuit, the node
     behind it, the same genesis. It serves those that opened in the last 35 minutes as **`/gates.txt`**, with
     the chain, the date and the directory lines, **signed by its account** (Ed25519 and ML-DSA-44, a domain
     tag). `murimaru` pins only that account (`gates_signer` in `networks.rs`, the auditor of the genesis) and
     refuses a list signed by anyone else, altered, older than 36 hours or from another chain. This is Tor's
     directory authority, with one authority: whoever controls the faucet's server already controlled the only
     gate.
   - **The client asks several gates at once** (up to 6 tried, 3 compared) and checks they agree on the genesis
     and on the block at the height all of them consider final. If they do not, it stops and says so. To
     deceive, every gate asked would have to lie the same way.
   - If the signed list cannot be had, the pinned gates of B106 still work, so older clients and a faucet that
     is down do not leave anyone out. `MURIMARU_GATES` still forces given gates; `MURIMARU_GATES_URL` and
     `MURIMARU_GATES_SIGNER` serve to try a network of one's own.
   - Still to do: a light client that checks the committee's ML-DSA finality signatures itself (B99), so that a
     single gate is enough and none can lie about the chain.
   - **Fixed on 2 January:** each probe left its circuit open (the local port that leads to the gate was never
     closed), so after about 64 probes the VPS gate was full and answered every client by closing. Now the
     connection owns its local port and closes it when it ends, and a gate also closes any circuit that brings
     nothing for 30 minutes, so no client can fill it by vanishing without saying so.
   - Only the client and the faucet changed.

109. **A wallet in a window** (asked: a graphical wallet; GTK, not Qt; Linux first). `murimaru wallet`, or the
   same program started as `murimaru-wallet`, opens a GTK 4 window with three tabs:
   - **Account**: balance, held funds, the address with a copy button, and sending, with a confirmation and a
     reminder that payments from the account are public.
   - **Himemaru**: private balance and notes, the size of the reserve (in red, with what it means, while it has
     fewer than the 100 notes a payment hides among), deposits split into notes, new invoices (copy or save as a
     file), private payments (paste the invoice or open its file) and withdrawals to any account.
   - **Names**: the names the account holds, where they point and until when; registering with the price shown
     before confirming, and the commit-reveal progress as it happens.
   - It is the same code as the commands, inside the same program, not a second program that reads their
     output: it reaches the chain the same way (local node, or the signed gates, B106 and B108) and uses the
     same data folder, account and private wallet. While it is open it keeps the private wallet's lock.
     English or Spanish, following `--lang`, `MURIMARU_LANG` or the desktop's language. Dark, no logos.
   - **Why GTK and a feature**: the server binaries stay static and without graphics libraries. The window is
     built with `--features gtk` on the user's own Linux (`scripts/compile.sh wallet`), so it links that
     system's GTK; the release carries one for recent glibc distributions. Windows and macOS later.
   - Only the client changed.

## C. Open decisions (whitepaper numbering)

- 11. Store parameters: replicas, epoch length, maximum validity, **publication cost**.
- 12. ~~Publication and rotation of onion keys~~ **solved** (B51).
- 13. ~~Handshake~~ **decided**: stays hybrid (B94).
- 14. ~~Tagging~~ **solved**: wide-block encryption and per-hop MAC chain (B96).
- 15. ~~Bootstrap length~~ **solved**: 214 epochs (B93).
- 16. (new) Move `DIR_BLOB_LEN` to a single place? Today it is in `mr-cell` and in `mr-desc`; a test in `mr-hs`
  checks they match.
- 17. ~~Post-quantum link~~ **solved**: TLS 1.3 with X25519MLKEM768 (B97).
- 18. ~~Tie relay identity and `PeerId`~~ **solved** (B39).
- 19. **Initial values of `mr-chain/src/params.rs`** (accepted as a starting point, to calibrate on the testnet):
  minimum bond 150 MRMR (≈ 0.0007 % of the supply), unbonding 21 epochs, penalties 20 / 50 / 1 %, producers 20 % of
  the emission, burn 10 %, cap 0.9, bootstrap 214 epochs, credit of 1 MiB per hop = 0.0001 MRMR, names from 5 to
  500 MRMR per year. Amounts are proportional to the supply.
- 20. ~~Destination of the reserve~~ **solved**: added to the next epoch (B92).
- 21. ~~Transaction fees~~ **solved** (B66). Amounts are provisional.
- 22. ~~Account address prefix~~ **solved**: 214 (B95).

## D. Code still to do (in planned order)

1. Network layer with `libp2p`: **done and verified** (`mr-net` transport, `mr-node` runtime, hidden service flow
   on localhost).
2. Relay selection and guards; relay directory from the chain (done: B51).
3. ~~Onion key rotation and key erasure~~ **done and verified** (B34).
4. Random cell padding, cover traffic, size and timing.
5. Publication credits and per-client cap (inverts the test of B3).
6. ~~*Tagging* mitigation~~ **done** (B96).
7. ~~Chain logic and economic model~~ **done** (`mr-chain`). Pallets, in this order:
   1. ~~Names~~ **done** (`chain/pallet-mr-names`).
   2. ~~Relays~~ **done** (`chain/pallet-mr-relays`, `mr-id`).
   3. ~~Bandwidth~~ **done** (`chain/pallet-mr-bandwidth`), measured by the committee itself (B68–B74).
   4. ~~Runtime and development node; the committee produces blocks and collects fees~~ **done**, with
      post-quantum-only consensus (B87). Weight benchmarks are missing; the epoch seed comes from the committee
      (B89).
   5. ~~The network reads relays and names from the chain and pays per circuit~~ **done** (`chain/client`, command
      `murimaru`), with proxy and panel for the browser (B76, B77).
   6. ~~Himemaru reserve~~ **done** (B84). ~~Anonymous credits from Himemaru~~ **done** (purses, B91). False-receipt
      proofs. ~~Probes~~ **done** (B68).
8. ~~Command-line client~~ **done** (`murimaru`), with a block explorer (B107). Packaging is missing.
9. External audit and review of `ml-kem` / `ml-dsa`.
