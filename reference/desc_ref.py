"""Reference for mr-desc: descriptor sizes and selection of relays on the ring.
(blake3 is not in Python's standard library; shake_256 is used here as a stand-in: only the LOGIC of
the selection and the byte counts are validated, not concrete values.)"""
import hashlib, os, random

# --- sizes (ML-DSA-44: vk 1312, signature 2420; ML-KEM-768 ek 1184) ---
MAX_INTRO, VK, SIG, EK, X = 8, 1312, 2420, 1184, 32
OFF_REV, OFF_FROM, OFF_UNTIL, OFF_N, OFF_INTRO = 1, 9, 17, 25, 26
OFF_X = OFF_INTRO + MAX_INTRO * 64; OFF_EK = OFF_X + X; OFF_PK = OFF_EK + EK; OFF_SIG = OFF_PK + VK
SIGNED_LEN, PLAIN_LEN = OFF_SIG, OFF_SIG + SIG
BLOB_LEN = 16 + PLAIN_LEN + 16
assert (OFF_X, OFF_EK, OFF_PK, SIGNED_LEN, PLAIN_LEN, BLOB_LEN) == (538, 570, 1754, 3066, 5486, 5518)

# --- ring ---
H = lambda *p: hashlib.shake_256(b"".join(p)).digest(32)
def relay_pos(rid, epoch, seed): return H(b"relay-ring", rid, epoch.to_bytes(8, "big"), seed)
def responsible(position, relays, epoch, seed, n):
    ring = sorted(set((relay_pos(r, epoch, seed), r) for r in relays))
    if not ring: return []
    start = next((i for i, (p, _) in enumerate(ring) if p >= position), len(ring))
    return [ring[(start + i) % len(ring)][1] for i in range(min(n, len(ring)))]

if __name__ == "__main__":
    random.seed(1); relays = [os.urandom(32) for _ in range(100)]; seed = os.urandom(32)
    ring = sorted((relay_pos(r, 5, seed), r) for r in relays)
    for _ in range(300):
        pos = os.urandom(32); got = responsible(pos, relays, 5, seed, 6)
        assert len(got) == 6 and len(set(got)) == 6
        idx = [[r for _, r in ring].index(g) for g in got]
        assert all((idx[i + 1] - idx[i]) % 100 == 1 for i in range(5)), "not consecutive"
    assert responsible(b"\xff" * 32, relays, 5, seed, 6)[0] == ring[0][1]          # wrap-around
    sh = relays[:]; random.shuffle(sh)
    assert responsible(b"\x10" * 32, relays, 5, seed, 6) == responsible(b"\x10" * 32, sh, 5, seed, 6)
    assert responsible(b"\x10" * 32, relays, 5, seed, 6) != responsible(b"\x10" * 32, relays, 6, seed, 6)
    assert len(responsible(os.urandom(32), relays[:3], 5, seed, 10)) == 3 and responsible(os.urandom(32), [], 5, seed, 6) == []
    print("OK: sizes and ring selection checked (consecutive, wrap-around, order-independent, rotation per epoch)")
    print(f"descriptor: signed={SIGNED_LEN} B, in the clear={PLAIN_LEN} B, encrypted blob={BLOB_LEN} B")
