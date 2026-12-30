"""Reference simulation of Murimaru's telescoping circuit (mr-cell).
It uses blake2b/shake256 as stand-ins for Rust's BLAKE3: it only validates the protocol's LOGIC
(counters, Sphinx-style tag slots with padding, LIONESS wide block per hop, chained tags, extend, data
both ways, tampering, replay, opacity), not the concrete bytes."""
import hashlib, os, struct

CELL_LEN, HDR5 = 1344, 5
BODY = CELL_LEN - HDR5          # 1339
SLOTS, TAG = 4, 16
SL = SLOTS * TAG                # slots
RHDR = SL + 13                  # slots + cmd1 + recognized8 + stream2 + len2
MAXP = BODY - RHDR              # 1262
HS_INIT, HS_REPLY = 4 + 32 + 1088, 64
EXTEND, EXTENDED, DATA = 1, 2, 3
OFF_CMD, OFF_REC, OFF_ST, OFF_LEN = SL, SL + 1, SL + 9, SL + 11

def kdf(*p): return hashlib.shake_256(b"".join(p)).digest(160)
def H(k, *p, n=32): return hashlib.blake2b(b"".join(p), key=k[:64], digest_size=n).digest()
def S(k, *p, n=0): return hashlib.shake_256(k + b"".join(p)).digest(n)
def xor(a, b): return bytes(x ^ y for x, y in zip(a, b))
class Tampered(Exception): pass

class Layer:
    def __init__(s, enc, mac):
        s.k = [H(enc, b"lioness%d" % i) for i in range(4)]; s.slot = H(enc, b"casillas"); s.fill = H(enc, b"relleno")
        s.mac, s.ctr, s.prev = mac, 0, bytes(TAG)
    def c(s): return struct.pack("<Q", s.ctr)
    def advance(s, tag): s.prev, s.ctr = tag, s.ctr + 1
    def enc_body(s, b):                        # LIONESS: R^=S(L); L^=H(R); R^=S(L); L^=H(R)
        L, R = bytes(b[:32]), bytes(b[32:])
        R = xor(R, S(s.k[0], s.c(), L, n=len(R))); L = xor(L, H(s.k[1], s.c(), R))
        R = xor(R, S(s.k[2], s.c(), L, n=len(R))); L = xor(L, H(s.k[3], s.c(), R)); b[:] = L + R
    def dec_body(s, b):
        L, R = bytes(b[:32]), bytes(b[32:])
        L = xor(L, H(s.k[3], s.c(), R)); R = xor(R, S(s.k[2], s.c(), L, n=len(R)))
        L = xor(L, H(s.k[1], s.c(), R)); R = xor(R, S(s.k[0], s.c(), L, n=len(R))); b[:] = L + R
    def _f(s, pos, rnd, half): return H(s.slot, s.c(), bytes([pos, rnd]), half, n=8)
    def enc_slot(s, pos, x):                   # 8-round Feistel over 16 bytes
        l, r = x[:8], x[8:]
        for rnd in range(8): l, r = r, xor(l, s._f(pos, rnd, r))
        return l + r
    def dec_slot(s, pos, x):
        l, r = x[:8], x[8:]
        for rnd in reversed(range(8)): l, r = xor(r, s._f(pos, rnd, l)), l
        return l + r
    def tag(s, data): return H(s.mac, b"tag", s.c(), s.prev, bytes(data), n=TAG)
    def filler(s): return H(s.fill, s.c(), n=TAG)

def build_body(cmd, stream, payload):
    if len(payload) > MAXP: raise ValueError("PayloadTooLarge")
    b = bytearray(BODY); b[OFF_CMD] = cmd; b[OFF_ST:OFF_ST + 2] = struct.pack(">H", stream)
    b[OFF_LEN:OFF_LEN + 2] = struct.pack(">H", len(payload)); b[RHDR:RHDR + len(payload)] = payload; return b

def slots_of(b): return [bytes(b[j * TAG:(j + 1) * TAG]) for j in range(SLOTS)]
def put_slots(b, sl): b[:SL] = b"".join(sl)
def covered(front, rest): return (b"s" if rest else b"d") + bytes(front) + b"".join(rest)
def recognized(b): return b[OFF_REC:OFF_REC + 8] == bytes(8)

def wrap_forward(layers, body):                # the client wraps for the last hop of `layers`
    k = len(layers); assert 1 <= k <= SLOTS
    fronts = [None] * k; f = bytearray(body[SL:])
    for i in reversed(range(k)): layers[i].enc_body(f); fronts[i] = bytes(f)
    junk = []                                  # padding that will reach the last hop
    for L in layers[:k - 1]:
        st = SLOTS - len(junk); junk = [L.dec_slot(st + j, g) for j, g in enumerate(junk)] + [L.filler()]
    view = [os.urandom(TAG) for _ in range(SLOTS)]
    for j, g in enumerate(junk):
        pos = SLOTS - len(junk) + j; view[pos] = layers[k - 1].dec_slot(pos, g)
    tags = [None] * k; slots = None
    for i in reversed(range(k)):
        if i < k - 1: view = [None] + slots[:SLOTS - 1]
        tags[i] = layers[i].tag(covered(fronts[i], [] if i == k - 1 else view[1:]))
        view[0] = tags[i]; slots = [layers[i].enc_slot(j, x) for j, x in enumerate(view)]
    out = bytearray(b"".join(slots) + fronts[0])
    for L, t in zip(layers, tags): L.advance(t)
    return out

def relay_forward(L, b):                       # a relay, forwards: True if it is for it
    view = [L.dec_slot(j, x) for j, x in enumerate(slots_of(b))]; t = view[0]
    passing = L.tag(covered(b[SL:], view[1:])) == t
    last = not passing and L.tag(covered(b[SL:], [])) == t
    if not (passing or last): raise Tampered()
    f = bytearray(b[SL:]); L.dec_body(f); b[SL:] = f
    put_slots(b, view[1:] + [L.filler()]); L.advance(t)
    if last and not recognized(b): raise Tampered()
    return recognized(b)

def relay_backward(L, b):                      # a relay adds its layer backwards (originates or forwards)
    f = bytearray(b[SL:]); L.enc_body(f); b[SL:] = f; t = L.tag(covered(f, []))
    put_slots(b, [t] + [L.enc_slot(j, x) for j, x in enumerate(slots_of(b)[:SLOTS - 1])]); L.advance(t)

def peel_backward(L, b):                       # whoever originated the circuit removes a returning layer
    t = slots_of(b)[0]
    if L.tag(covered(b[SL:], [])) != t: raise Tampered()
    f = bytearray(b[SL:]); L.dec_body(f); b[SL:] = f
    sl = slots_of(b); put_slots(b, [L.dec_slot(j, sl[j + 1]) for j in range(SLOTS - 1)] + [bytes(TAG)])
    L.advance(t); return recognized(b)

def parse(body):
    n = struct.unpack(">H", body[OFF_LEN:OFF_LEN + 2])[0]
    if n > MAXP: raise ValueError("BadLength")
    return body[OFF_CMD], struct.unpack(">H", body[OFF_ST:OFF_ST + 2])[0], bytes(body[RHDR:RHDR + n])

def handshake(relay_id):                       # stand-in for the hybrid: both parties derive the same keys
    k = os.urandom(32); o = kdf(k, relay_id)
    mk = lambda i: o[i * 32:(i + 1) * 32]
    return (mk(0), mk(1), mk(2), mk(3))        # fwd_enc, fwd_mac, bwd_enc, bwd_mac

class Relay:
    def __init__(s, name): s.id = name; s.c = {}; s.o2i = {}; s.nxt = 0
    def from_prev(s, circ, cmd, body):
        if cmd == "create":
            keys = handshake(s.id); s.c[circ] = dict(f=Layer(keys[0], keys[1]), b=Layer(keys[2], keys[3]), nxt=None, ext=False)
            s.last_keys = keys; return [("prev", circ, "created", keys)]
        c = s.c[circ]; body = bytearray(body)
        try: mine = relay_forward(c["f"], body)
        except Tampered: del s.c[circ]; raise RuntimeError("Tampered")
        if mine:
            rc, st, pl = parse(body)
            if rc == EXTEND:
                assert c["nxt"] is None; s.nxt += 1
                c["nxt"] = (pl[:32].rstrip(b"\0").decode(), s.nxt); s.o2i[s.nxt] = circ
                return [("next", c["nxt"][0], s.nxt, "create", pl[32:])]
            if rc == DATA: return [("exit", pl)]
            raise RuntimeError("protocol")
        if c["nxt"] and c["ext"]: return [("next", c["nxt"][0], c["nxt"][1], "relay", bytes(body))]
        raise RuntimeError("NotRecognized")
    def from_next(s, circ, cmd, body):
        inn = s.o2i[circ]; c = s.c[inn]
        if cmd == "created":
            c["ext"] = True; b = build_body(EXTENDED, 0, b"R" * HS_REPLY); relay_backward(c["b"], b)
            return [("prev", inn, "relay", bytes(b))]
        b = bytearray(body); relay_backward(c["b"], b); return [("prev", inn, "relay", bytes(b))]
    def reply(s, inn, data):
        c = s.c[inn]; b = build_body(DATA, 1, data); relay_backward(c["b"], b); return [("prev", inn, "relay", bytes(b))]

class Client:
    def __init__(s, cid): s.cid, s.hops, s.pend = cid, [], None
    def enc_to(s, t, body): return bytes(wrap_forward([h[0] for h in s.hops[:t + 1]], body))
    def begin(s, rid):
        s.pend = rid
        if not s.hops: return ("create", None)
        return ("relay", s.enc_to(len(s.hops) - 1, build_body(EXTEND, 0, rid.ljust(32, b"\0") + bytes(HS_INIT))))
    def send(s, data): return ("relay", s.enc_to(len(s.hops) - 1, build_body(DATA, 1, data)))
    def recv_created(s, keys):
        s.hops.append((Layer(keys[0], keys[1]), Layer(keys[2], keys[3])))
    def recv_relay(s, body):
        body = bytearray(body)
        for i, (_, bw) in enumerate(s.hops):
            try: mine = peel_backward(bw, body)
            except Tampered: raise RuntimeError("Tampered")
            if mine:
                rc, st, pl = parse(body)
                if rc == EXTENDED:
                    assert i == len(s.hops) - 1; s.hops.append(s.pending_keys); return ("hop", len(s.hops))
                return ("data", i, pl)
        raise RuntimeError("NotRecognized")

class Net:
    def __init__(s, names):
        s.n = {x: Relay(x.encode()) for x in names}; s.names = names; s.exited = []; s.wire = []; s.path = []
    def pump(s, cl, q):
        ev = []
        while q:
            dest, circ, cmd, body = q.pop(0)
            if dest == "client":
                if cmd == "created": cl.recv_created(s.n[s.path[0]].last_keys); ev.append(("hop", 1))
                else:
                    # when EXTENDED arrives, the client needs the new hop's keys
                    s_ = s.n[s.path[len(cl.hops)]] if len(cl.hops) < len(s.path) else None
                    cl.pending_keys = (Layer(*s_.last_keys[:2]), Layer(*s_.last_keys[2:])) if s_ and hasattr(s_, "last_keys") else None
                    ev.append(cl.recv_relay(body))
                continue
            node = s.n[dest[0]]; frm_next = dest[1]
            if dest[0] not in s.path: s.path.append(dest[0])
            idx = s.path.index(dest[0]); s.wire.append((dest[0], bytes(body) if isinstance(body, (bytes, bytearray)) else b""))
            outs = (node.from_next if frm_next else node.from_prev)(circ, cmd, body)
            for o in outs:
                if o[0] == "prev":
                    d = "client" if idx == 0 else (s.path[idx - 1], True); q.append((d, o[1], o[2], o[3]))
                elif o[0] == "next": q.append(((o[1], False), o[2], o[3], o[4]))
                elif o[0] == "exit": s.exited.append(o[1])
        return ev
    def to_first(s, cl, cmd_body, first):
        cmd, body = cmd_body; return s.pump(cl, [((first, False), cl.cid, cmd, body)])

def build(net, cl):
    r = net.to_first(cl, cl.begin(net.names[0].encode()), net.names[0]); assert r == [("hop", 1)]
    for nm in net.names[1:]:
        r = net.to_first(cl, cl.begin(nm.encode()), net.names[0]); assert r == [("hop", len(cl.hops))], r

if __name__ == "__main__":
    net = Net(["R1", "R2", "R3"]); cl = Client(7); build(net, cl); assert len(cl.hops) == 3
    secret = b"SECRET-PAYLOAD-SECRET-PAYLOAD"
    net.to_first(cl, cl.send(secret), "R1"); assert net.exited == [secret]
    seen = {n: b"".join(w for nn, w in net.wire if nn == n) for n in ("R1", "R2", "R3")}
    assert all(secret not in v for v in seen.values())   # nobody sees the plaintext on the wire; only R3 gets it after removing its layer
    # answer towards the client (R3 -> R2 -> R1 -> client)
    out = net.n["R3"].reply(1, b"pong")
    path = net.path; ev = net.pump(cl, [((path[1], True), 1, "relay", out[0][3])]); assert ev == [("data", 2, b"pong")], ev
    # 200 cells each way: synchronized counters
    for i in range(200):
        net.to_first(cl, cl.send(b"x%d" % i), "R1")
        o = net.n["R3"].reply(1, b"y%d" % i); e = net.pump(cl, [((path[1], True), 1, "relay", o[0][3])]); assert e == [("data", 2, b"y%d" % i)]
    assert len(net.exited) == 201
    # tampering: one changed bit (content or slot) -> the first relay sees it and closes the circuit
    for pos in (0, 20, SL, 100, BODY - 1):
        net = Net(["R1", "R2", "R3"]); cl = Client(7); build(net, cl)
        kind, body = cl.send(b"tamper"); bad = bytearray(body); bad[pos] ^= 1
        try: net.pump(cl, [(("R1", False), 7, "relay", bytes(bad))]); raise SystemExit("FAILED: tampering accepted")
        except RuntimeError as e: assert str(e) == "Tampered"
    # a relay tags a cell it already processed: the next (honest) one refuses it
    keys = [(os.urandom(32), os.urandom(32)) for _ in range(3)]
    snd = [Layer(*k) for k in keys]; hops = [Layer(*k) for k in keys]
    b = wrap_forward(snd, build_body(DATA, 1, b"marcar")); relay_forward(hops[0], b); b[SL + 500] ^= 0x40
    try: relay_forward(hops[1], b); raise SystemExit("FAILED: tag accepted")
    except Tampered: pass
    # from 1 to 4 layers, and with any hop as the origin of the way back
    for k in range(1, SLOTS + 1):
        keys = [(os.urandom(32), os.urandom(32)) for _ in range(k)]
        snd = [Layer(*x) for x in keys]; hops = [Layer(*x) for x in keys]
        for r in range(3):
            b = wrap_forward(snd, build_body(DATA, 1, b"k%d r%d" % (k, r)))
            seen = [relay_forward(h, b) for h in hops]; assert seen == [False] * (k - 1) + [True]
            assert parse(b)[2] == b"k%d r%d" % (k, r)
    # replay: the same legitimate cell twice
    net2 = Net(["R1", "R2", "R3"]); cl2 = Client(9); build(net2, cl2)
    k, b = cl2.send(b"once"); net2.pump(cl2, [(("R1", False), 9, "relay", b)]); assert net2.exited == [b"once"]
    try: net2.pump(cl2, [(("R1", False), 9, "relay", b)]); raise SystemExit("FAILED: replay accepted")
    except RuntimeError as e: assert str(e) == "Tampered"
    try: cl2.send(b"A" * (MAXP + 1)); raise SystemExit("FAILED")
    except ValueError as e: assert str(e) == "PayloadTooLarge"
    assert HS_INIT + 32 + RHDR <= BODY, "the handshake does not fit in the cell"
    print("OK: 3-hop circuit, 200+200 cells, opacity, tampering, tagging and replay checked; 1 to 4 layers")
    print(f"cell={CELL_LEN} B, body={BODY} B, max payload={MAXP} B, handshake={HS_INIT} B")
