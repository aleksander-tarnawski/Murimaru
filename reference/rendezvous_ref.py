"""Reference simulation of the introduction and rendezvous protocol (mr-cell / hidden services).
Same approach as circuit_ref.py: stand-ins (shake/blake2b) for BLAKE3 and a simulated 'KEM'
(the client picks k and the relay derives the same keys). It validates LOGIC: introduction tokens,
rendezvous cookie, splice at the RP, end-to-end hop as the 4th hop, synchronized counters, tampering
and replay."""
import hashlib, os, struct
from circuit_ref import (Layer, Tampered, build_body, parse, wrap_forward, relay_forward, relay_backward,
                         peel_backward, BODY, MAXP)

EXTEND, EXTENDED, DATA = 1, 2, 3
EST_INTRO, INTRO_EST, INTRODUCE1, INTRODUCE2, INTRO_ACK = 4, 5, 6, 7, 8
EST_REND, REND_EST, REND1, REND2 = 9, 10, 11, 12
INIT = 1124

def kdf(*p, n=128): return hashlib.shake_256(b"".join(p)).digest(n)
def keys_from(k, tag):
    o = kdf(k, tag); return tuple(o[i * 32:(i + 1) * 32] for i in range(4))   # fe, fm, be, bm
def pad32(b): return b.ljust(32, b"\0")

class Relay:
    def __init__(s, name): s.id = pad32(name.encode()); s.name = name; s.c = {}; s.o2i = {}; s.nxt = 0; s.intro = {}; s.rend = {}; s.splice = {}
    def orig(s, key, cmd, payload):
        c = s.c[key]; b = build_body(cmd, 0, payload); relay_backward(c["b"], b); return ("prev", key[0], key[1], "relay", bytes(b))
    def drop(s, key):
        c = s.c.pop(key, None)
        if c is None: return []
        outs = []
        if c["nxt"]: s.o2i.pop(c["nxt"][1], None); outs.append(("next", c["nxt"][0], c["nxt"][1], "destroy", b""))
        for d in (s.intro, s.rend):
            for k in [k for k, v in d.items() if v == key]: del d[k]
        other = s.splice.pop(key, None)
        if other is not None:
            s.splice.pop(other, None); outs += s.drop(other); outs.append(("prev", other[0], other[1], "destroy", b""))
        return outs
    def from_prev(s, frm, circ, cmd, body):
        key = (frm, circ)
        if cmd == "create":
            assert key not in s.c, "duplicate"
            k = keys_from(body[:32], s.id); s.c[key] = dict(f=Layer(k[0], k[1]), b=Layer(k[2], k[3]), nxt=None, ext=False)
            return [("prev", frm, circ, "created", None)]
        if cmd == "destroy": return s.drop(key)
        c = s.c[key]; body = bytearray(body)
        try: mine = relay_forward(c["f"], body)
        except Tampered: s.drop(key); raise RuntimeError("Tampered")
        if mine:
            rc, st, pl = parse(body)
            if rc == EXTEND:
                assert c["nxt"] is None; s.nxt += 1; c["nxt"] = (pl[:32].rstrip(b"\0").decode(), s.nxt); s.o2i[s.nxt] = key
                return [("next", c["nxt"][0], s.nxt, "create", pl[32:64])]
            if rc == DATA: return [("exit", pl)]
            if rc == EST_INTRO:
                if pl[:32] in s.intro: raise RuntimeError("token in use")
                s.intro[pl[:32]] = key; return [s.orig(key, INTRO_EST, b"")]
            if rc == INTRODUCE1:
                tok, rest = pl[:32], pl[32:]
                svc = s.intro.get(tok)
                if svc is None or svc not in s.c: return [s.orig(key, INTRO_ACK, b"\x01")]
                return [s.orig(svc, INTRODUCE2, rest), s.orig(key, INTRO_ACK, b"\x00")]
            if rc == EST_REND:
                if pl[:32] in s.rend: raise RuntimeError("cookie in use")
                s.rend[pl[:32]] = key; return [s.orig(key, REND_EST, b"")]
            if rc == REND1:
                cookie, reply = pl[:32], pl[32:]
                cl = s.rend.pop(cookie)               # only once
                s.splice[key] = cl; s.splice[cl] = key
                return [s.orig(cl, REND2, reply)]
            raise RuntimeError("protocol")
        if c["nxt"] and c["ext"]: return [("next", c["nxt"][0], c["nxt"][1], "relay", bytes(body))]
        if key in s.splice:                            # splice: goes to the other circuit in the backward direction
            other = s.splice[key]; relay_backward(s.c[other]["b"], body); return [("prev", other[0], other[1], "relay", bytes(body))]
        raise RuntimeError("NotRecognized")
    def from_next(s, circ, cmd, body):
        key = s.o2i[circ]; c = s.c[key]
        if cmd == "destroy": return s._destroy_from_next(key)
        if cmd == "created":
            c["ext"] = True; b = build_body(EXTENDED, 0, b"R" * 64); relay_backward(c["b"], b); return [("prev", key[0], key[1], "relay", bytes(b))]
        b = bytearray(body); relay_backward(c["b"], b); return [("prev", key[0], key[1], "relay", bytes(b))]
    def _destroy_from_next(s, key):
        c = s.c.get(key)
        if c and c["nxt"]: c["nxt"] = None        # the next one already closed
        outs = s.drop(key); return outs + [("prev", key[0], key[1], "destroy", b"")]

class Client:
    def __init__(s, cid, first): s.cid, s.first, s.hops, s.pend = cid, first, [], None
    def enc_to(s, t, body): return ("relay", bytes(wrap_forward([h[0] for h in s.hops[:t + 1]], body)))
    def begin(s, rid, k):
        s.pend = (rid, k)
        if not s.hops: return ("create", k)
        return s.enc_to(len(s.hops) - 1, build_body(EXTEND, 0, pad32(rid) + k))
    def send_cmd(s, hop, cmd, payload): return s.enc_to(hop, build_body(cmd, 0 if cmd != DATA else 1, payload))
    def add_hop(s, fe, fm, be, bm, e2e=True): s.hops.append((Layer(fe, fm), Layer(be, bm), e2e))
    def recv(s, cmd, body):
        if cmd == "created":
            rid, k = s.pend; s.pend = None; fe, fm, be, bm = keys_from(k[:32], pad32(rid)); s.add_hop(fe, fm, be, bm, False); return ("hop", len(s.hops))
        body = bytearray(body)
        for i, (_, bw, e2e) in enumerate(s.hops):
            # the end-to-end layer receives as one more hop of the other side's circuit
            try: mine = relay_forward(bw, body) if e2e else peel_backward(bw, body)
            except Tampered: raise RuntimeError("Tampered")
            if mine:
                rc, st, pl = parse(body)
                if rc == EXTENDED:
                    assert i == len(s.hops) - 1; rid, k = s.pend; s.pend = None
                    s.add_hop(*keys_from(k[:32], pad32(rid)), False); return ("hop", len(s.hops))
                return ("cmd", i, rc, pl)
        raise RuntimeError("NotRecognized")

class Net:
    def __init__(s, names): s.n = {x: Relay(x) for x in names}; s.cl = {}; s.link = {}; s.exited = []
    def add_client(s, cid, first): s.cl[cid] = Client(cid, first); s.link[f"cl{cid}"] = cid; return s.cl[cid]
    def pump(s, cid, cell):
        c = s.cl[cid]; cmd, body = cell
        q = [("node", c.first, False, f"cl{cid}", cid, cmd, body)]; ev = []
        while q:
            kind, name, from_next, frm, circ, cmd, body = q.pop(0)
            if kind == "client": ev.append((s.link[name], s.cl[s.link[name]].recv(cmd, body))); continue
            node = s.n[name]
            outs = node.from_next(circ, cmd, body) if from_next else node.from_prev(frm, circ, cmd, body)
            for o in outs:
                if o[0] == "prev":
                    if o[1] in s.link: q.append(("client", o[1], False, name, o[2], o[3], o[4]))
                    else: q.append(("node", o[1], True, name, o[2], o[3], o[4]))
                elif o[0] == "next": q.append(("node", o[1], False, name, o[2], o[3], o[4]))
                elif o[0] == "exit": s.exited.append(o[1])
        return ev
    def build(s, cid, path):
        c = s.add_client(cid, path[0])
        for rid in path:
            r = s.pump(cid, c.begin(rid.encode(), os.urandom(32))); assert r == [(cid, ("hop", len(c.hops)))], r
        return c

if __name__ == "__main__":
    net = Net(["S1", "S2", "IP", "C1", "C2", "RP", "D1", "D2", "T1", "T2"])
    token, cookie = os.urandom(32), os.urandom(32)
    # 1) the service sets up its introduction point (circuit 201 -> S1,S2,IP)
    svc_intro = net.build(201, ["S1", "S2", "IP"])
    assert net.pump(201, svc_intro.send_cmd(2, EST_INTRO, token)) == [(201, ("cmd", 2, INTRO_EST, b""))]
    # the same token cannot be registered twice (another circuit, an impostor's)
    imp = net.build(299, ["D1", "D2", "IP"])
    try: net.pump(299, imp.send_cmd(2, EST_INTRO, token)); raise SystemExit("FAILED: duplicate token accepted")
    except RuntimeError as e: assert "token" in str(e)
    # 2) the client sets up its rendezvous point (circuit 101 -> C1,C2,RP)
    cli_rp = net.build(101, ["C1", "C2", "RP"])
    assert net.pump(101, cli_rp.send_cmd(2, EST_REND, cookie)) == [(101, ("cmd", 2, REND_EST, b""))]
    # 3) the client introduces itself (circuit 102 -> D1,D2,IP) with a 'handshake' init and data encrypted with it
    cli_intro = net.build(102, ["D1", "D2", "IP"])
    init = os.urandom(INIT); stream = kdf(init, b"intro", n=64)
    plain = pad32(b"RP") + cookie; enc = bytes(a ^ b for a, b in zip(plain, stream))
    payload = token + init + enc + hashlib.blake2b(enc, key=stream[:32], digest_size=16).digest()
    assert len(payload) <= MAXP, len(payload)
    ev = net.pump(102, cli_intro.send_cmd(2, INTRODUCE1, payload))
    got = {e[0]: e[1] for e in ev}
    assert got[102] == ("cmd", 2, INTRO_ACK, b"\x00")                 # ack to the client
    assert got[201][0] == "cmd" and got[201][2] == INTRODUCE2          # introduction to the service
    i2 = got[201][3]; assert i2 == payload[32:]                        # the IP only removes the token
    # unknown token -> NACK, without reaching the service
    bad = os.urandom(32) + payload[32:]; ev = net.pump(102, cli_intro.send_cmd(2, INTRODUCE1, bad))
    assert ev == [(102, ("cmd", 2, INTRO_ACK, b"\x01"))]
    # 4) the service decrypts, connects to the RP and sends RENDEZVOUS1 (circuit 202 -> T1,T2,RP)
    s_init, s_enc, s_tag = i2[:INIT], i2[INIT:INIT + 64], i2[INIT + 64:]
    s_stream = kdf(s_init, b"intro", n=64); s_plain = bytes(a ^ b for a, b in zip(s_enc, s_stream))
    assert s_plain[:32].rstrip(b"\0") == b"RP" and s_plain[32:] == cookie
    svc_rp = net.build(202, ["T1", "T2", "RP"])
    e2e = keys_from(s_init, b"e2e"); reply = os.urandom(64)
    ev = net.pump(202, svc_rp.send_cmd(2, REND1, cookie + reply))
    # 5) the client receives RENDEZVOUS2 and adds the end-to-end hop (4th hop)
    assert ev == [(101, ("cmd", 2, REND2, reply))], ev
    cli_rp.add_hop(*keys_from(init, b"e2e"))                            # client: fwd = client->service
    svc_rp.add_hop(e2e[2], e2e[3], e2e[0], e2e[1])                      # service: roles reversed
    # a cookie only works once
    try: net.pump(202, svc_rp.send_cmd(2, REND1, cookie + reply)); raise SystemExit("FAILED: cookie reused")
    except KeyError: pass
    # 6) end-to-end data through 6 relays + splice; 200 round trips
    secret = b"SECRETO-E2E-SECRETO-E2E"
    ev = net.pump(101, cli_rp.send_cmd(3, DATA, secret)); assert ev == [(202, ("cmd", 3, DATA, secret))], ev
    for i in range(200):
        m = b"there%d" % i; assert net.pump(101, cli_rp.send_cmd(3, DATA, m)) == [(202, ("cmd", 3, DATA, m))]
        r = b"back%d" % i; assert net.pump(202, svc_rp.send_cmd(3, DATA, r)) == [(101, ("cmd", 3, DATA, r))]
    # 7) the RP never sees the content: end-to-end encryption (the RP only has its own layer)
    kind, body = cli_rp.send_cmd(3, DATA, secret)
    assert secret not in bytes(body)       # what leaves the client does not contain the plaintext
    # 8) tampering and replay on the end-to-end stretch
    kind, body = cli_rp.send_cmd(3, DATA, b"x"); bad = bytearray(body); bad[200] ^= 1
    try: net.pump(101, ("relay", bytes(bad))); raise SystemExit("FAILED: tampering accepted")
    except RuntimeError as e: assert "Tampered" in str(e)
    # 9) destroying the introduction circuit frees the token (propagates through S1 -> S2 -> IP)
    net.pump(201, ("destroy", b""))
    assert not net.n["IP"].intro, "the token should have been freed"
    svc2 = net.build(301, ["S1", "S2", "IP"])
    assert net.pump(301, svc2.send_cmd(2, EST_INTRO, token)) == [(301, ("cmd", 2, INTRO_EST, b""))]
    print("OK: introduction by token, rendezvous by cookie, splice at the RP, 4th end-to-end hop, 400 cells, unique token/cookie, tampering refused")
    print(f"INTRODUCE1 = {len(payload)} B (max. {MAXP})")
